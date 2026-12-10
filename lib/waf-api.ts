// ============================================================================
// lib/waf-api.ts
// ----------------------------------------------------------------------------
// Shared client for the Check Point Infinity Portal WAF GraphQL API, used by
// every script in this folder. One robust implementation instead of three
// diverging copies:
//
//   - Login with token renewal (the JWT lasts 30 min) and one retry on 401.
//   - Timeouts on every request; GraphQL errors returned with HTTP 200 and
//     non-JSON bodies (e.g. a gateway 502 HTML page) become WafApiError
//     instead of crashing or being silently ignored.
//   - Queries are retried on network errors / 5xx; mutations are NOT (a
//     retry could duplicate the change).
//   - "current session is publishing" (another publish running with the same
//     API key) is rejected before processing: every operation waits and
//     retries, mutations included.
//   - Task polling that never mistakes an error for "finished".
//   - publishAndEnforce in the portal's order (publish → wait for the
//     PublishPolicy task → enforce → wait for the EnforcePolicy task), only
//     when something is actually pending.
// ============================================================================

import { parse as parseYaml } from "jsr:@std/yaml";

export const DEFAULT_GRAPHQL_URL = "https://cloudinfra-gw.portal.checkpoint.com/app/waf//graphql";
export const PROFILE_TYPES = ["Docker", "CloudGuardAppSecGateway", "Embedded", "Kubernetes", "AppSecSaaS"];

// Task statuses that mean "keep waiting". Anything else is terminal.
const NON_TERMINAL_TASK_STATUSES = new Set(["InProgress", "Pending", "Queued", "Created"]);

export class WafApiError extends Error {
    constructor(message: string, readonly code?: string, readonly status?: number) {
        super(message);
        this.name = "WafApiError";
    }
}

export interface WafClientOptions {
    authUrl: string;
    clientId: string;
    accessKey: string;
    graphqlUrl?: string;
    timeoutMs?: number;          // Per request. Default 60 s.
    queryRetries?: number;       // Extra attempts for queries on transient errors. Default 2.
    retryDelayMs?: number;       // Base backoff. Default 2 s (x attempt).
    busyRetries?: number;        // Attempts while another publish is running. Default 12.
    busyDelayMs?: number;        // Wait between those attempts. Default 5 s.
    logger?: Logger;
}

export interface Task {
    id: string;
    type?: string;
    status: string;
    message?: string | null;
    errorCode?: string | null;
    taskData?: {
        publishData?: {
            isValid?: boolean | null;
            errors?: { message: string }[];
            warnings?: { message: string }[];
            isNginxErrors?: boolean | null;
        } | null;
    } | null;
}

export interface PendingState {
    draftChanges: number;        // sessionStatus.numberOfChanges (not yet published)
    unenforcedSessions: number;  // published but not yet enforced
}

export interface PublishEnforceResult {
    ok: boolean;
    published: boolean;
    enforced: boolean;
    reason: string;
}

// ----------------------------------------------------------------------------
// Logger: console + append-only run log file.
// ----------------------------------------------------------------------------

export class Logger {
    constructor(private readonly filePath: string | null = null) {}

    info(msg: string) { this.write("INFO", msg, console.log); }
    warn(msg: string) { this.write("WARN", msg, console.warn); }
    error(msg: string) { this.write("ERROR", msg, console.error); }

    private write(level: string, msg: string, out: (m: string) => void) {
        out(level === "INFO" ? msg : `${level}: ${msg}`);
        if (!this.filePath) return;
        try {
            Deno.writeTextFileSync(this.filePath, `${new Date().toISOString()} ${level} ${msg}\n`, { append: true });
        } catch { /* logging must never break the run */ }
    }
}

// Run log name in the current directory: YYYY-MM-DD-HH-MM_<suffix>.log
export function runLogPath(suffix: string): string {
    const d = new Date();
    const p = (n: number) => String(n).padStart(2, "0");
    return `./${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}-${p(d.getHours())}-${p(d.getMinutes())}_${suffix}_output.log`;
}

// ----------------------------------------------------------------------------
// Config / environment helpers.
// ----------------------------------------------------------------------------

export class ConfigError extends Error {
    constructor(message: string) {
        super(message);
        this.name = "ConfigError";
    }
}

// Reads and parses a YAML file. Throws ConfigError with a readable message.
export async function loadYamlFile(path: string): Promise<any> {
    let text: string;
    try {
        text = await Deno.readTextFile(path);
    } catch (e) {
        throw new ConfigError(`cannot read ${path}: ${(e as Error).message}`);
    }
    let parsed: any;
    try {
        parsed = parseYaml(text);
    } catch (e) {
        throw new ConfigError(`invalid YAML in ${path}: ${(e as Error).message}`);
    }
    if (!parsed || typeof parsed !== "object") throw new ConfigError(`${path} is empty or not a YAML mapping`);
    return parsed;
}

// Reads the `configuration:` block shared by all YAML files.
export function readProfileConfig(config: any, path: string): { profile: string; region?: string } {
    const c = config?.configuration;
    if (!c || typeof c.profile !== "string" || !c.profile.trim()) {
        throw new ConfigError(`${path}: configuration.profile is required`);
    }
    if (c.region !== undefined && typeof c.region !== "string") {
        throw new ConfigError(`${path}: configuration.region must be a string`);
    }
    return { profile: c.profile.trim(), region: c.region?.trim() };
}

// Returns the WafClient options from WAFAUTHURL / WAFKEY / WAFSECRET.
export function credentialsFromEnv(): Pick<WafClientOptions, "authUrl" | "clientId" | "accessKey"> {
    const names = ["WAFAUTHURL", "WAFKEY", "WAFSECRET"];
    const missing = names.filter((n) => !Deno.env.get(n));
    if (missing.length) throw new ConfigError(`missing environment variable(s): ${missing.join(", ")} (load them with dotenvx / --env-file)`);
    return {
        authUrl: Deno.env.get("WAFAUTHURL")!,
        clientId: Deno.env.get("WAFKEY")!,
        accessKey: Deno.env.get("WAFSECRET")!,
    };
}

// ----------------------------------------------------------------------------
// Client
// ----------------------------------------------------------------------------

export class WafClient {
    private token: string | null = null;
    private tokenExpiresAt = 0;
    private readonly graphqlUrl: string;
    private readonly timeoutMs: number;
    private readonly queryRetries: number;
    private readonly retryDelayMs: number;
    private readonly busyRetries: number;
    private readonly busyDelayMs: number;
    readonly log: Logger;

    constructor(private readonly opts: WafClientOptions) {
        this.graphqlUrl = opts.graphqlUrl ?? DEFAULT_GRAPHQL_URL;
        this.timeoutMs = opts.timeoutMs ?? 60_000;
        this.queryRetries = opts.queryRetries ?? 2;
        this.retryDelayMs = opts.retryDelayMs ?? 2_000;
        this.busyRetries = opts.busyRetries ?? 12;
        this.busyDelayMs = opts.busyDelayMs ?? 5_000;
        this.log = opts.logger ?? new Logger();
    }

    // ---- auth -------------------------------------------------------------

    async login(): Promise<void> {
        let response: Response;
        try {
            response = await fetch(this.opts.authUrl, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ clientId: this.opts.clientId, accessKey: this.opts.accessKey }),
                signal: AbortSignal.timeout(this.timeoutMs),
            });
        } catch (e) {
            throw new WafApiError(`login request failed: ${(e as Error).message}`);
        }
        const text = await response.text();
        const body = safeJson(text);
        if (!response.ok || !body?.data?.token) {
            throw new WafApiError(`login failed: HTTP ${response.status} ${snippet(body ?? text)}`, undefined, response.status);
        }
        this.token = body.data.token;
        const ttl = Number(body.data.expiresIn ?? 1800);
        this.tokenExpiresAt = Date.now() + ttl * 1000;
        this.log.info(`Login successful (token valid ${Math.round(ttl / 60)} min)`);
    }

    // Test hook: pretend the token expires at `epochMs` (0 = already expired).
    _setTokenForTests(token: string | null, epochMs: number) {
        this.token = token;
        this.tokenExpiresAt = epochMs;
    }

    // ---- GraphQL ----------------------------------------------------------

    // Executes an operation and returns `data`. Throws WafApiError on any
    // failure (HTTP, GraphQL errors, non-JSON, timeout).
    async gql<T = any>(operationName: string, query: string, variables: Record<string, unknown> = {}): Promise<T> {
        const isMutation = /^\s*mutation\b/.test(query);
        const maxAttempts = isMutation ? 1 : 1 + this.queryRetries;
        let authRetried = false;
        let busyRetried = 0;

        for (let attempt = 1; ; attempt++) {
            // Renew 2 minutes before expiry.
            if (!this.token || Date.now() > this.tokenExpiresAt - 120_000) await this.login();

            let response: Response;
            try {
                response = await fetch(this.graphqlUrl, {
                    method: "POST",
                    headers: { "Authorization": `Bearer ${this.token}`, "Content-Type": "application/json" },
                    body: JSON.stringify({ operationName, variables, query }),
                    signal: AbortSignal.timeout(this.timeoutMs),
                });
            } catch (e) {
                // Network error or timeout. A mutation may or may not have
                // been applied — never retried.
                const err = new WafApiError(`${operationName}: request failed: ${(e as Error).message}`);
                if (attempt < maxAttempts) { await this.backoff(operationName, attempt, err); continue; }
                throw err;
            }

            const text = await response.text();
            const body = safeJson(text);

            if (response.status === 401 && !authRetried) {
                // The request was rejected before being processed: safe to
                // retry once, mutations included.
                authRetried = true;
                this.log.warn(`${operationName}: HTTP 401 — renewing token and retrying`);
                this.tokenExpiresAt = 0;
                attempt--;
                continue;
            }
            if (!response.ok) {
                const err = new WafApiError(`${operationName}: HTTP ${response.status} ${snippet(body ?? text)}`, firstCode(body), response.status);
                if (response.status >= 500 && attempt < maxAttempts) { await this.backoff(operationName, attempt, err); continue; }
                throw err;
            }
            if (body === null) {
                throw new WafApiError(`${operationName}: non-JSON response: ${snippet(text)}`, undefined, response.status);
            }
            if (body.errors?.length) {
                const msg = body.errors.map((e: any) => e?.message ?? JSON.stringify(e)).join("; ");
                if (/session is publishing/i.test(msg) && busyRetried < this.busyRetries) {
                    // Rejected before processing because a publish is running
                    // for this API key: safe to wait and retry, mutations too.
                    busyRetried++;
                    this.log.warn(`${operationName}: a publish is in progress — waiting ${this.busyDelayMs / 1000}s (${busyRetried}/${this.busyRetries})`);
                    await sleep(this.busyDelayMs);
                    attempt--;
                    continue;
                }
                throw new WafApiError(`${operationName}: ${msg}`, firstCode(body), response.status);
            }
            return body.data as T;
        }
    }

    // Like gql() but logs and returns null instead of throwing. For per-item
    // calls in batch loops where one failure must not stop the batch.
    async tryGql<T = any>(operationName: string, query: string, variables: Record<string, unknown> = {}): Promise<T | null> {
        try {
            return await this.gql<T>(operationName, query, variables);
        } catch (e) {
            this.log.error((e as Error).message);
            return null;
        }
    }

    private async backoff(_op: string, attempt: number, err: Error) {
        const ms = this.retryDelayMs * attempt;
        this.log.warn(`${err.message} — retry ${attempt}/${this.queryRetries} in ${ms / 1000}s`);
        await sleep(ms);
    }

    // ---- profiles / assets ------------------------------------------------

    // Resolves an AppSecSaaS profile by exact name. The region returned is
    // the profile's REAL region; a different region in the YAML is reported
    // and ignored (a mismatch breaks certificate handling).
    async resolveProfile(name: string, yamlRegion?: string): Promise<{ id: string; name: string; region: string }> {
        const data = await this.gql(
            "ConfigProfiles",
            "query ConfigProfiles($filters: ProfileFilter) {\n  getProfiles(filters: $filters) {\n    id\n    name\n    profileType\n    ... on AppSecSaaSProfile {\n      region\n    }\n  }\n}\n",
            { filters: { profileType: ["AppSecSaaS"] } },
        );
        const profiles: any[] = data?.getProfiles ?? [];
        const match = profiles.find((p) => p.name === name);
        if (!match) {
            throw new ConfigError(`no AppSecSaaS profile named "${name}". Available: ${profiles.map((p) => p.name).join(", ") || "(none)"}`);
        }
        if (yamlRegion && match.region && yamlRegion !== match.region) {
            this.log.warn(`configuration.region "${yamlRegion}" does not match the profile's real region "${match.region}" — using "${match.region}"`);
        }
        this.log.info(`Profile "${match.name}" → ${match.id} (${match.region})`);
        return { id: match.id, name: match.name, region: match.region };
    }

    // Every Web Application asset of the tenant (paginated), with URLs,
    // upstream and proxy settings.
    async listWebAssets(): Promise<WebAsset[]> {
        const pageSize = 100; // API maximum
        const out: WebAsset[] = [];
        for (let offset = 0; ; offset += pageSize) {
            const data = await this.gql(
                "WafAssetsDetails",
                "query WafAssetsDetails($matchSearch: [String], $globalObject: Boolean, $filters: AssetsFilter, $paging: Paging) {\n  getWafAssets(matchSearch: $matchSearch, globalObject: $globalObject, filters: $filters, paging: $paging) {\n    assets {\n      id\n      name\n      assetType\n      ... on WebApplicationAsset {\n        URLs { id URL }\n        upstreamURL\n        proxySetting { id key value }\n      }\n    }\n  }\n}\n",
                { matchSearch: [""], globalObject: false, filters: { class: ["workload"] }, paging: { offset, limit: pageSize } },
            );
            const page: any[] = data?.getWafAssets?.assets ?? [];
            for (const a of page) {
                out.push({
                    id: a.id,
                    name: a.name,
                    assetType: a.assetType,
                    urls: (a.URLs ?? []).map((u: any) => u.URL),
                    upstream: a.upstreamURL ?? null,
                    proxySetting: a.proxySetting ?? [],
                });
            }
            if (page.length < pageSize) return out;
        }
    }

    // ---- tasks ------------------------------------------------------------

    async getTask(id: string): Promise<Task> {
        const data = await this.gql(
            "Task",
            "query Task($id: ID!) {\n  getTask(id: $id) {\n    id\n    type\n    status\n    message\n    errorCode\n    taskData {\n      publishData {\n        isValid\n        errors { message }\n        warnings { message }\n        isNginxErrors\n      }\n    }\n  }\n}\n",
            { id },
        );
        const task = data?.getTask;
        if (!task?.status) throw new WafApiError(`Task ${id}: response without status`);
        return task;
    }

    // Polls until the task reaches a terminal status. Transient errors are
    // tolerated (up to maxConsecutiveErrors in a row) but NEVER treated as
    // completion. Throws on timeout. The default timeout is long on purpose:
    // a publish that provisions a CPManaged certificate can take minutes.
    async waitForTask(id: string, opts: { timeoutMs?: number; intervalMs?: number; maxConsecutiveErrors?: number } = {}): Promise<Task> {
        const timeoutMs = opts.timeoutMs ?? 30 * 60_000;
        const intervalMs = opts.intervalMs ?? 2_000;
        const maxErrors = opts.maxConsecutiveErrors ?? 5;
        const deadline = Date.now() + timeoutMs;
        let errors = 0;
        let lastStatus = "";
        while (Date.now() < deadline) {
            try {
                const task = await this.getTask(id);
                errors = 0;
                if (task.status !== lastStatus) {
                    this.log.info(`Task ${task.type ?? id}: ${task.status}`);
                    lastStatus = task.status;
                }
                if (!NON_TERMINAL_TASK_STATUSES.has(task.status)) return task;
            } catch (e) {
                errors++;
                this.log.warn(`polling task ${id} failed (${errors}/${maxErrors}): ${(e as Error).message}`);
                if (errors >= maxErrors) throw new WafApiError(`task ${id}: giving up after ${maxErrors} consecutive polling errors`);
            }
            await sleep(intervalMs);
        }
        throw new WafApiError(`task ${id} still not finished after ${Math.round(timeoutMs / 1000)}s`);
    }

    // ---- publish / enforce ------------------------------------------------

    // Set when a failed mutation still left changes in the draft (see
    // guardedMutation). A run with dirty === true must not publish.
    dirty = false;

    async draftCount(): Promise<number> {
        const s = await this.gql("sessionStatus", "query sessionStatus {\n  sessionStatus {\n    numberOfChanges\n  }\n}\n");
        return Number(s?.sessionStatus?.numberOfChanges ?? 0);
    }

    // Runs a mutation (fn signals failure by throwing or returning null/false). On
    // failure, checks whether the backend left a change in the draft anyway
    // and if so (or if that cannot be checked) sets `dirty`. Observed (Dec
    // 2026): linkSaasCertificate with an unknown certificateId answers with a
    // back-end error AND unlinks the domain from its current certificate in
    // the draft — publishing that would leave the domain without a cert.
    async guardedMutation<T>(what: string, fn: () => Promise<T>): Promise<T> {
        const before = await this.draftCount().catch(() => null);
        let result: T | undefined;
        let error: unknown = null;
        try {
            result = await fn();
            if (result !== null && result !== false) return result; // void = success
        } catch (e) {
            error = e;
        }
        const after = await this.draftCount().catch(() => null);
        if (before === null || after === null || after > before) {
            this.dirty = true;
            this.log.error(`${what} failed but ${after === null || before === null ? "the draft could not be checked" : `the draft grew from ${before} to ${after} change(s)`} — this run will NOT publish.`);
        }
        if (error) throw error;
        return result as T;
    }

    async pendingState(): Promise<PendingState> {
        const s = await this.gql("sessionStatus", "query sessionStatus {\n  sessionStatus {\n    numberOfChanges\n  }\n}\n");
        const u = await this.gql("getUnenforcedPublishedSessions", "query getUnenforcedPublishedSessions {\n  getUnenforcedPublishedSessions {\n    id\n  }\n}\n");
        return {
            draftChanges: Number(s?.sessionStatus?.numberOfChanges ?? 0),
            unenforcedSessions: (u?.getUnenforcedPublishedSessions ?? []).length,
        };
    }

    // Publishes the draft and waits for the PublishPolicy task. Returns the
    // finished task; throws if it did not succeed or is not valid.
    async publish(): Promise<Task> {
        const data = await this.gql(
            "asyncPublishChanges",
            "mutation asyncPublishChanges($profileTypes: [ProfileType!], $skipNginxValidation: Boolean) {\n  asyncPublishChanges(profileTypes: $profileTypes, skipNginxValidation: $skipNginxValidation)\n}\n",
            { profileTypes: PROFILE_TYPES },
        );
        const taskId = data?.asyncPublishChanges;
        if (!taskId) throw new WafApiError("asyncPublishChanges returned no task id");
        const task = await this.waitForTask(taskId);
        const pd = task.taskData?.publishData;
        for (const w of pd?.warnings ?? []) this.log.warn(`publish warning: ${w.message}`);
        if (task.status !== "Succeeded" || pd?.isValid === false) {
            const errs = (pd?.errors ?? []).map((e) => e.message).join("; ");
            throw new WafApiError(`publish ${task.status}${task.message ? `: ${task.message}` : ""}${errs ? ` — ${errs}` : ""}`);
        }
        return task;
    }

    // Enforces and waits for the EnforcePolicy task. Throws unless Succeeded.
    async enforce(): Promise<Task> {
        const data = await this.gql(
            "enforcePolicy",
            "mutation enforcePolicy($profilesIds: [ID!], $profileTypes: [ProfileType!]) {\n  enforcePolicy(profilesIds: $profilesIds, profileTypes: $profileTypes) {\n    id\n    status\n  }\n}\n",
            { profilesIds: [], profileTypes: PROFILE_TYPES },
        );
        const taskId = data?.enforcePolicy?.id;
        if (!taskId) throw new WafApiError("enforcePolicy returned no task id");
        const task = await this.waitForTask(taskId);
        if (task.status !== "Succeeded") {
            throw new WafApiError(`enforce ${task.status}${task.message ? `: ${task.message}` : ""}${task.errorCode ? ` (${task.errorCode})` : ""}`);
        }
        return task;
    }

    // publish (if there is a draft) → enforce (if there is anything to
    // enforce). `force` enforces even when nothing looks pending — some
    // certificate states need an enforce without showing up as pending.
    async publishAndEnforce(opts: { force?: boolean } = {}): Promise<PublishEnforceResult> {
        let state: PendingState;
        try {
            state = await this.pendingState();
        } catch (e) {
            return { ok: false, published: false, enforced: false, reason: `cannot read pending state: ${(e as Error).message}` };
        }
        this.log.info(`Pending: ${state.draftChanges} draft change(s), ${state.unenforcedSessions} published-not-enforced session(s)`);
        if (state.draftChanges === 0 && state.unenforcedSessions === 0 && !opts.force) {
            return { ok: true, published: false, enforced: false, reason: "nothing pending" };
        }

        let published = false;
        if (state.draftChanges > 0) {
            this.log.info("Publishing...");
            try {
                await this.publish();
                published = true;
            } catch (e) {
                return { ok: false, published: false, enforced: false, reason: (e as Error).message };
            }
        }

        this.log.info("Enforcing...");
        try {
            await this.enforce();
        } catch (e) {
            return { ok: false, published, enforced: false, reason: (e as Error).message };
        }
        return { ok: true, published, enforced: true, reason: "published and enforced" };
    }

    async discardChanges(): Promise<boolean> {
        const data = await this.gql("discardChanges", "mutation discardChanges {\n  discardChanges\n}\n");
        return data?.discardChanges === true;
    }
}

export interface WebAsset {
    id: string;
    name: string;
    assetType: string;
    urls: string[];
    upstream: string | null;
    proxySetting: { id: string; key: string; value: string }[];
}

// ----------------------------------------------------------------------------
// small utils
// ----------------------------------------------------------------------------

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function safeJson(text: string): any | null {
    try {
        return JSON.parse(text);
    } catch {
        return null;
    }
}

function snippet(v: unknown): string {
    const s = typeof v === "string" ? v : JSON.stringify(v);
    return s.length > 300 ? s.slice(0, 300) + "…" : s;
}

function firstCode(body: any): string | undefined {
    return body?.errors?.[0]?.extensions?.code;
}

// End of a run that made changes item by item (upload / apply): never
// publishes a dirty run, honours --no-enforce, publishes + enforces once
// otherwise, and rolls back when that fails and the draft was only ours.
// Returns the problems to add to the run's failure count.
export async function finishRun(
    client: WafClient,
    opts: { changed: boolean; noEnforce: boolean; draftBefore: number; enforceHint: string },
): Promise<string[]> {
    const log = client.log;
    const discardIfOurs = async () => {
        if (opts.draftBefore === 0) {
            log.warn("Discarding this run's draft (successful items included). Fix the errors and re-run: completed items are skipped.");
            try { await client.discardChanges(); } catch (e) { log.error(`discardChanges failed: ${(e as Error).message}`); }
        } else {
            log.warn("Draft left as is (it also contains changes not made by this run). Review it in the portal before publishing.");
        }
    };
    if (client.dirty) {
        log.error("A failed call left changes in the draft — NOT publishing.");
        await discardIfOurs();
        return ["a failed call left changes in the draft — not published"];
    }
    if (!opts.changed) {
        log.info("No changes in this run — skipping publish/enforce.");
        return [];
    }
    if (opts.noEnforce) {
        log.info(`--no-enforce: changes left pending. ${opts.enforceHint}`);
        return [];
    }
    const r = await client.publishAndEnforce();
    if (r.ok) {
        log.info(`Publish/enforce: ${r.reason}`);
        return [];
    }
    log.error(`Publish/enforce failed: ${r.reason}`);
    if (!r.published) await discardIfOurs();
    return [`publish/enforce: ${r.reason}`];
}
