// ============================================================================
// deploy-assets-checkpoint-waf-saas.ts
// ----------------------------------------------------------------------------
// Creates Web Application assets in Check Point CloudGuard WAF SaaS /
// Infinity Next from assets.yaml. Two certificate modes: own certificate
// (BYOC, uploaded later with upload-certificate-checkpoint-wafsaas.ts) and
// Check Point-managed (CPManaged).
//
// Usage:
//   dotenvx run -- deno run -A deploy-assets-checkpoint-waf-saas.ts [--dry-run] [--no-enforce]
//     --dry-run     validate assets.yaml, compare with the tenant and print
//                   the plan; change nothing
//     --no-enforce  leave the changes pending (apply later with
//                   enforce-checkpoint-wafsaas.ts)
//
// Flow:
//   1. Validate the whole YAML locally (names, URLs, upstream, flags,
//      duplicates inside the file).
//   2. Read every asset of the tenant (paginated) and build a plan:
//        create       → asset does not exist
//        skip         → exists (differences in URLs/upstream are reported,
//                       never changed)
//        host-update  → exists but its Host header differs from the YAML
//        conflict     → one of its URLs already belongs to another asset
//   3. Execute the plan; one failing asset does not stop the batch.
//   4. A single publish + enforce at the end, only if something is pending.
//
// Exit code: 0 all OK, 1 at least one asset / publish / enforce failed,
// 2 bad usage or configuration.
// ============================================================================

import {
    ConfigError,
    credentialsFromEnv,
    loadYamlFile,
    Logger,
    readProfileConfig,
    runLogPath,
    WafApiError,
    WafClient,
    WebAsset,
} from "./lib/waf-api.ts";

export interface DesiredAsset {
    name: string;
    urls: string[];          // normalised
    ownCertificate: boolean; // true → BYOC, false → CPManaged
    upstream: string;        // normalised
    host?: string;           // optional Host header rewrite
}

export type PlanAction =
    | { kind: "create"; asset: DesiredAsset }
    | { kind: "skip"; asset: DesiredAsset; existing: WebAsset; notes: string[] }
    | { kind: "host-update"; asset: DesiredAsset; existing: WebAsset; notes: string[] }
    | { kind: "conflict"; asset: DesiredAsset; reason: string };

// ----------------------------------------------------------------------------
// Validation (pure, unit-tested)
// ----------------------------------------------------------------------------

// Normalises an asset/upstream URL: http(s) only, lower-case host, no
// credentials/query/fragment, no trailing "/" for the root path.
export function normalizeUrl(raw: string, what: string): string {
    let u: URL;
    try {
        u = new URL(raw.trim());
    } catch {
        throw new Error(`${what} "${raw}" is not a valid URL (expected https://host[:port][/path])`);
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(`${what} "${raw}": scheme must be http or https`);
    if (!u.hostname) throw new Error(`${what} "${raw}": missing host`);
    if (u.username || u.password) throw new Error(`${what} "${raw}": credentials in the URL are not allowed`);
    if (u.search || u.hash) throw new Error(`${what} "${raw}": query string / fragment not allowed`);
    const path = u.pathname === "/" ? "" : u.pathname.replace(/\/+$/, "");
    return `${u.protocol}//${u.host.toLowerCase()}${path}`;
}

const HOST_RE = /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(:\d{1,5})?$/;

// Validates the `assets:` list. Returns the valid assets and one error per
// invalid entry (invalid entries are skipped, the rest can still run).
export function validateAssets(raw: unknown): { assets: DesiredAsset[]; errors: string[] } {
    const errors: string[] = [];
    const assets: DesiredAsset[] = [];
    if (!Array.isArray(raw) || raw.length === 0) {
        return { assets, errors: ["assets: must be a non-empty list"] };
    }
    const seenNames = new Map<string, number>();
    const seenUrls = new Map<string, string>();

    raw.forEach((entry: any, i: number) => {
        const where = `assets[${i}]${entry?.name ? ` (${entry.name})` : ""}`;
        const errs: string[] = [];
        if (!entry || typeof entry !== "object") {
            errors.push(`${where}: must be a mapping`);
            return;
        }
        const name = typeof entry.name === "string" ? entry.name.trim() : "";
        if (!name) errs.push("name is required");

        let urls: string[] = [];
        const rawUrls: unknown[] = typeof entry.domain === "string"
            ? entry.domain.split(",").map((s: string) => s.trim()).filter(Boolean)
            : Array.isArray(entry.domain) ? entry.domain : [];
        if (rawUrls.length === 0) errs.push("domain is required (string with comma-separated URLs, or a list)");
        for (const r of rawUrls) {
            if (typeof r !== "string") { errs.push(`domain entry ${JSON.stringify(r)} is not a string`); continue; }
            try { urls.push(normalizeUrl(r, "domain")); } catch (e) { errs.push((e as Error).message); }
        }
        urls = [...new Set(urls)];

        if (typeof entry.owncertificate !== "boolean") {
            errs.push(`owncertificate must be true (BYOC) or false (CPManaged), got ${JSON.stringify(entry.owncertificate)}`);
        }

        let upstream = "";
        if (typeof entry.upstream !== "string" || !entry.upstream.trim()) errs.push("upstream is required");
        else {
            try { upstream = normalizeUrl(entry.upstream, "upstream"); } catch (e) { errs.push((e as Error).message); }
        }

        let host: string | undefined;
        if (entry.host !== undefined && entry.host !== null && entry.host !== "") {
            if (typeof entry.host !== "string" || !HOST_RE.test(entry.host.trim())) {
                errs.push(`host "${entry.host}" must be a hostname[:port], without scheme or path`);
            } else host = entry.host.trim();
        }

        // Duplicates inside the YAML.
        if (name) {
            if (seenNames.has(name)) errs.push(`duplicate name (also assets[${seenNames.get(name)}])`);
            else seenNames.set(name, i);
        }
        for (const u of urls) {
            const owner = seenUrls.get(u.toLowerCase());
            if (owner && owner !== name) errs.push(`URL ${u} is also used by asset "${owner}" in this file`);
            else seenUrls.set(u.toLowerCase(), name);
        }

        if (errs.length) errors.push(`${where}: ${errs.join("; ")}`);
        else assets.push({ name, urls, ownCertificate: entry.owncertificate, upstream, host });
    });
    return { assets, errors };
}

// Current Host header rewrite of an asset, if any.
export function currentHost(a: WebAsset): string | undefined {
    const enabled = a.proxySetting.find((p) => p.key === "isSetHeader")?.value === "true";
    const header = a.proxySetting.find((p) => p.key === "setHeader" && /^host:/i.test(p.value));
    return enabled && header ? header.value.replace(/^host:\s*/i, "") : undefined;
}

// Compares the desired assets with the tenant and decides what to do.
export function buildPlan(desired: DesiredAsset[], existing: WebAsset[]): PlanAction[] {
    const byName = new Map(existing.map((a) => [a.name, a]));
    const urlOwner = new Map<string, string>();
    for (const a of existing) {
        for (const u of a.urls) {
            try { urlOwner.set(normalizeUrl(u, "url").toLowerCase(), a.name); } catch { /* ignore odd stored values */ }
        }
    }

    return desired.map((asset): PlanAction => {
        const ex = byName.get(asset.name);
        if (ex) {
            const notes: string[] = [];
            const exUrls = new Set(ex.urls.map((u) => { try { return normalizeUrl(u, "url").toLowerCase(); } catch { return u; } }));
            const missing = asset.urls.filter((u) => !exUrls.has(u.toLowerCase()));
            if (missing.length) notes.push(`URLs in the YAML but not in the asset (not changed): ${missing.join(", ")}`);
            if (ex.upstream && asset.upstream && normalizeUrl(ex.upstream, "upstream") !== asset.upstream) {
                notes.push(`upstream differs: tenant ${ex.upstream}, YAML ${asset.upstream} (not changed)`);
            }
            if (ex.assetType && ex.assetType !== "WebApplication") notes.push(`existing asset is of type ${ex.assetType}`);
            if (asset.host && currentHost(ex) !== asset.host) return { kind: "host-update", asset, existing: ex, notes };
            return { kind: "skip", asset, existing: ex, notes };
        }
        for (const u of asset.urls) {
            const owner = urlOwner.get(u.toLowerCase());
            if (owner) return { kind: "conflict", asset, reason: `URL ${u} already belongs to asset "${owner}"` };
        }
        return { kind: "create", asset };
    });
}

// ----------------------------------------------------------------------------
// API calls specific to assets
// ----------------------------------------------------------------------------

// Name-uniqueness pre-flight (the portal calls it before the wizard). Catches
// names reserved by other object types.
async function validateName(client: WafClient, name: string): Promise<boolean> {
    const data = await client.gql(
        "validateName",
        "query validateName($name: String!, $type: ObjectType!) {\n  validateName(name: $name, type: $type)\n}\n",
        { name, type: "Asset" },
    );
    return data?.validateName === true;
}

// Creates the asset with the portal wizard. Payload verified against HAR
// captures of the real wizard:
//   - profileInput.region must be the profile's REAL region (a mismatch
//     silently breaks CPManaged certificate validation).
//   - profileInput.id/name must be the existing profile; empty values make
//     the portal create a throwaway profile.
//   - deployCertificateManually follows ownCertificate (hardcoding true makes
//     CPManaged assets show up as "My certificates").
//   - No AIGuard block; APIProtection has exactly 3 modes.
async function newAssetByWizard(
    client: WafClient,
    a: DesiredAsset,
    profile: { id: string; name: string; region: string },
): Promise<string> {
    const data = await client.gql(
        "newAssetByWizard",
        "mutation newAssetByWizard($assetType: AssetType!, $assetInput: wizardAssetInput!, $profileInput: wizardProfileInput!, $zoneInput: wizardZoneInput, $parameterInput: wizardParameterInput, $practiceInput: [wizardPracticeInput], $reportTriggerInput: wizardReportTriggerInput) {\n  newAssetByWizard(\n    assetType: $assetType\n    assetInput: $assetInput\n    profileInput: $profileInput\n    zoneInput: $zoneInput\n    parameterInput: $parameterInput\n    practiceInput: $practiceInput\n    reportTriggerInput: $reportTriggerInput\n  ) {\n    id\n    name\n  }\n}\n",
        {
            assetType: "WebApplication",
            assetInput: {
                name: a.name,
                URLs: a.urls,
                tags: [],
                stage: "Staging",
                uriPromptPairs: [],
                expectedPrompts: "wide",
                expectedUsers: "all",
                applicationDescription: "",
                llmModel: "",
                sourceIdentifiers: [{ sourceIdentifier: "XForwardedFor", values: [] }],
                deployCertificateManually: a.ownCertificate,
                state: "Active",
                upstreamURL: a.upstream,
            },
            profileInput: {
                name: profile.name,
                id: profile.id,
                profileType: "AppSecSaaS",
                region: profile.region,
                saasCertificateType: a.ownCertificate ? "BYOC" : "CPManaged",
                isWildcard: false,
                managedByNginx: false,
                profileManagedBy: null,
            },
            zoneInput: {},
            parameterInput: { numOfSources: 3, sourcesIdentifiers: [] },
            practiceInput: [
                {
                    practiceType: "WebApplication",
                    modes: [
                        { mode: "Learn", subPractice: "" },
                        { mode: "AccordingToPractice", subPractice: "WebAttacks" },
                        { mode: "AccordingToPractice", subPractice: "IPS" },
                    ],
                },
                {
                    practiceType: "APIProtection",
                    modes: [
                        { mode: "Disabled", subPractice: "" },
                        { mode: "Disabled", subPractice: "APIDiscovery" },
                        { mode: "Disabled", subPractice: "SchemaValidation" },
                    ],
                },
            ],
            reportTriggerInput: {},
        },
    );
    const id = data?.newAssetByWizard?.id;
    if (!id) throw new WafApiError("newAssetByWizard returned no asset id");
    return id;
}

// Sets (or changes) the Host header rewrite. The portal stores it as two
// proxy setting items: isSetHeader=true and setHeader="Host:<value>".
async function setHostHeader(client: WafClient, asset: { id: string; proxySetting: WebAsset["proxySetting"] }, host: string) {
    const add: { key: string; value: string }[] = [];
    const update: { id: string; key: string; value: string }[] = [];
    const isSet = asset.proxySetting.find((p) => p.key === "isSetHeader");
    const header = asset.proxySetting.find((p) => p.key === "setHeader" && /^host:/i.test(p.value));
    if (!isSet) add.push({ key: "isSetHeader", value: "true" });
    else if (isSet.value !== "true") update.push({ id: isSet.id, key: "isSetHeader", value: "true" });
    if (!header) add.push({ key: "setHeader", value: `Host:${host}` });
    else update.push({ id: header.id, key: "setHeader", value: `Host:${host}` });

    const data = await client.gql(
        "updateWebApplicationProxySetting",
        "mutation updateWebApplicationProxySetting($id: ID!, $addProxySettingItems: [WebApplicationProxySettingItemsInput], $removeProxySettingItems: [ID], $updateProxySettingItems: [WebApplicationProxySettingItemsUpdateInput]) {\n  updateWebApplicationProxySetting(\n    id: $id\n    addProxySettingItems: $addProxySettingItems\n    removeProxySettingItems: $removeProxySettingItems\n    updateProxySettingItems: $updateProxySettingItems\n  )\n}\n",
        { id: asset.id, addProxySettingItems: add, updateProxySettingItems: update, removeProxySettingItems: [] },
    );
    if (data?.updateWebApplicationProxySetting === false) throw new WafApiError("updateWebApplicationProxySetting returned false");
}

// ----------------------------------------------------------------------------
// Main
// ----------------------------------------------------------------------------

function describe(p: PlanAction): string {
    const a = p.asset;
    const cert = a.ownCertificate ? "BYOC" : "CPManaged";
    switch (p.kind) {
        case "create": return `CREATE    ${a.name} [${cert}] ${a.urls.join(", ")} → ${a.upstream}${a.host ? ` (Host: ${a.host})` : ""}`;
        case "skip": return `EXISTS    ${a.name} (${p.existing.id}) — skipped`;
        case "host-update": return `HOST      ${a.name} (${p.existing.id}) — Host header ${currentHost(p.existing) ?? "(none)"} → ${a.host}`;
        case "conflict": return `CONFLICT  ${a.name} — ${p.reason}`;
    }
}

async function main(): Promise<number> {
    const args = Deno.args;
    const unknown = args.filter((a) => !["--dry-run", "--no-enforce"].includes(a));
    if (unknown.length) {
        console.error(`Unknown argument(s): ${unknown.join(" ")}\nUsage: deploy-assets-checkpoint-waf-saas.ts [--dry-run] [--no-enforce]`);
        return 2;
    }
    const dryRun = args.includes("--dry-run");
    const noEnforce = args.includes("--no-enforce");
    const log = new Logger(dryRun ? null : runLogPath("deploy-assets"));

    // 1. Local validation — before touching the API.
    const config = await loadYamlFile("assets.yaml");
    const { profile: profileName, region: yamlRegion } = readProfileConfig(config, "assets.yaml");
    const { assets, errors: validationErrors } = validateAssets(config.assets);
    for (const e of validationErrors) log.error(`INVALID ${e}`);
    if (assets.length === 0) {
        log.error("No valid assets to process.");
        return validationErrors.length ? 2 : 0;
    }

    // 2. Tenant state + plan.
    const client = new WafClient({ ...credentialsFromEnv(), logger: log });
    const profile = await client.resolveProfile(profileName, yamlRegion);
    const existing = await client.listWebAssets();
    const plan = buildPlan(assets, existing);

    log.info(`Plan (${dryRun ? "dry run" : "execute"}):`);
    for (const p of plan) {
        log.info(`  ${describe(p)}`);
        if (p.kind === "skip" || p.kind === "host-update") for (const n of p.notes) log.warn(`    ${p.asset.name}: ${n}`);
    }
    const failures: string[] = [...validationErrors];
    for (const p of plan) if (p.kind === "conflict") failures.push(`${p.asset.name}: ${p.reason}`);
    if (dryRun) {
        log.info(`Dry run: ${plan.filter((p) => p.kind === "create").length} to create, ${plan.filter((p) => p.kind === "host-update").length} Host updates, ${failures.length} problem(s). Nothing changed.`);
        return failures.length ? 1 : 0;
    }

    // Changes already pending (someone working in the portal, or a previous
    // failed run) would be published together with ours. Report it, and do
    // not auto-discard on failure in that case.
    const before = await client.pendingState();
    if (before.draftChanges > 0) {
        log.warn(`The tenant already has ${before.draftChanges} unpublished change(s) not made by this run — they will be published too, and will not be discarded if the publish fails.`);
    }

    // 3. Execute.
    let created = 0, hostUpdated = 0;
    for (const p of plan) {
        if (p.kind === "skip" || p.kind === "conflict") continue;
        const a = p.asset;
        try {
            if (p.kind === "create") {
                if (!(await validateName(client, a.name))) throw new Error(`name "${a.name}" is not valid or already used by another object`);
                const id = await client.guardedMutation(`newAssetByWizard ${a.name}`, () => newAssetByWizard(client, a, profile));
                created++;
                log.info(`CREATED ${a.name} (${id}) [${a.ownCertificate ? "BYOC" : "CPManaged"}]`);
                if (a.host) {
                    try {
                        await client.guardedMutation(`Host header ${a.name}`, () => setHostHeader(client, { id, proxySetting: [] }, a.host!));
                        log.info(`HOST    ${a.name}: Host ${a.host}`);
                    } catch (e) {
                        failures.push(`${a.name}: created, but Host header failed: ${(e as Error).message}`);
                        log.error(`${a.name}: created, but Host header failed (re-run to retry): ${(e as Error).message}`);
                    }
                }
            } else {
                await client.guardedMutation(`Host header ${a.name}`, () => setHostHeader(client, p.existing, a.host!));
                hostUpdated++;
                log.info(`HOST    ${a.name}: Host ${currentHost(p.existing) ?? "(none)"} → ${a.host}`);
            }
        } catch (e) {
            failures.push(`${a.name}: ${(e as Error).message}`);
            log.error(`FAILED  ${a.name}: ${(e as Error).message}`);
        }
    }

    // 4. Single publish + enforce — never when a failed call left residue in
    // the draft (it could contain a half-applied change).
    if (client.dirty) {
        failures.push("a failed call left changes in the draft — not published");
        log.error("A failed call left changes in the draft — NOT publishing.");
        if (before.draftChanges === 0) {
            log.warn("Discarding this run's draft (successful items included). Fix the errors and re-run: completed items are skipped.");
            try { await client.discardChanges(); } catch (e) { log.error(`discardChanges failed: ${(e as Error).message}`); }
        } else {
            log.warn("Draft left as is (it also contains changes not made by this run). Review it in the portal before publishing.");
        }
    } else if (noEnforce) {
        log.info("--no-enforce: changes left pending. Apply them with enforce-checkpoint-wafsaas.ts.");
    } else {
        const r = await client.publishAndEnforce();
        if (!r.ok) {
            failures.push(`publish/enforce: ${r.reason}`);
            log.error(`Publish/enforce failed: ${r.reason}`);
            if (!r.published && before.draftChanges === 0 && (created || hostUpdated)) {
                // The draft only holds this run's changes: roll back so the
                // next run starts clean.
                log.warn("Discarding this run's unpublished changes...");
                try { await client.discardChanges(); } catch (e) { log.error(`discardChanges failed: ${(e as Error).message}`); }
            } else if (!r.published) {
                log.warn("Draft left as is (it contains changes not made by this run). Review it in the portal.");
            }
        } else {
            log.info(`Publish/enforce: ${r.reason}`);
        }
    }

    log.info(`Summary: ${created} created, ${hostUpdated} Host updated, ${plan.filter((p) => p.kind === "skip").length} skipped, ${failures.length} problem(s).`);
    return failures.length ? 1 : 0;
}

if (import.meta.main) {
    main()
        .then((code) => Deno.exit(code))
        .catch((error) => {
            console.error(error instanceof ConfigError ? `Configuration error: ${error.message}` : `Error: ${error?.message ?? error}`);
            Deno.exit(error instanceof ConfigError ? 2 : 1);
        });
}
