// Offline tests: WafClient against a local mock of the auth + GraphQL API.
// Covers the failure modes the scripts must survive: 401, gateway 5xx with
// HTML bodies, timeouts, GraphQL errors with HTTP 200, task polling errors,
// publish/enforce failures.
// Run: deno test -A tests/
import { assert, assertEquals, assertRejects } from "jsr:@std/assert";
import { ConfigError, Logger, WafApiError, WafClient } from "../lib/waf-api.ts";

type Handler = (op: string, vars: any, auth: string) => Response | Promise<Response>;

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const data = (d: unknown) => json({ data: d });

// One mock server for all tests; each test installs its handler.
let handler: Handler = () => data({});
let logins = 0;
let loginStatus = 200;
const calls: string[] = [];
const server = Deno.serve({ port: 0, onListen: () => {} }, async (req) => {
    const url = new URL(req.url);
    if (url.pathname === "/auth") {
        logins++;
        if (loginStatus !== 200) return json({ error: "bad credentials" }, loginStatus);
        return json({ data: { token: `tok${logins}`, expiresIn: 1800 } });
    }
    const body = await req.json();
    calls.push(body.operationName);
    return await handler(body.operationName, body.variables, req.headers.get("Authorization") ?? "");
});
const base = `http://127.0.0.1:${server.addr.port}`;

function client(opts: Partial<ConstructorParameters<typeof WafClient>[0]> = {}) {
    calls.length = 0;
    logins = 0;
    loginStatus = 200;
    return new WafClient({
        authUrl: `${base}/auth`, clientId: "id", accessKey: "key", graphqlUrl: `${base}/graphql`,
        retryDelayMs: 5, timeoutMs: 2000, logger: new Logger(null), ...opts,
    });
}
const Q = "query x { a }";
const M = "mutation y { b }";

// --- gql -----------------------------------------------------------------------
Deno.test("gql: returns data, logs in once", async () => {
    const c = client();
    handler = () => data({ a: 1 });
    assertEquals(await c.gql("x", Q), { a: 1 });
    await c.gql("x", Q);
    assertEquals(logins, 1);
});

Deno.test("gql: GraphQL errors with HTTP 200 → WafApiError with code", async () => {
    const c = client();
    handler = () => json({ errors: [{ message: "boom", extensions: { code: "domain-not-found" } }] });
    const e = await assertRejects(() => c.gql("x", Q), WafApiError, "boom");
    assertEquals((e as WafApiError).code, "domain-not-found");
    assertEquals(calls.length, 1); // not retried
});

Deno.test("gql: gateway 502 HTML on a query → retried, then error (no crash)", async () => {
    const c = client({ queryRetries: 2 });
    handler = () => new Response("<html>502 Bad Gateway</html>", { status: 502 });
    await assertRejects(() => c.gql("x", Q), WafApiError, "HTTP 502");
    assertEquals(calls.length, 3);
});

Deno.test("gql: transient 503 then OK on a query → succeeds", async () => {
    const c = client();
    let n = 0;
    handler = () => (++n === 1 ? new Response("unavailable", { status: 503 }) : data({ a: 2 }));
    assertEquals(await c.gql("x", Q), { a: 2 });
});

Deno.test("gql: 502 on a mutation → NOT retried (could duplicate the change)", async () => {
    const c = client();
    handler = () => new Response("<html>502</html>", { status: 502 });
    await assertRejects(() => c.gql("y", M), WafApiError, "HTTP 502");
    assertEquals(calls.length, 1);
});

const BUSY = { errors: [{ message: "current session is publishing, cannot execute other operations during the publishing process." }] };

Deno.test("gql: 'session is publishing' → waits and retries, mutations too", async () => {
    const c = client({ busyDelayMs: 5 });
    let n = 0;
    handler = () => (++n <= 3 ? json(BUSY) : data({ ok: true }));
    assertEquals(await c.gql("y", M), { ok: true });
    assertEquals(calls.length, 4);
});

Deno.test("gql: publish never ends → error after busyRetries", async () => {
    const c = client({ busyDelayMs: 5, busyRetries: 2 });
    handler = () => json(BUSY);
    await assertRejects(() => c.gql("x", Q), WafApiError, "session is publishing");
    assertEquals(calls.length, 3);
});

Deno.test("gql: non-JSON 200 → clear error", async () => {
    const c = client();
    handler = () => new Response("<html>maintenance</html>", { status: 200 });
    await assertRejects(() => c.gql("x", Q), WafApiError, "non-JSON");
});

Deno.test("gql: 401 → re-login and retry once (mutations too)", async () => {
    const c = client();
    handler = (_op, _v, auth) => (auth === "Bearer tok1" ? json({}, 401) : data({ ok: true }));
    assertEquals(await c.gql("y", M), { ok: true });
    assertEquals(logins, 2);
    assertEquals(calls.length, 2);
});

Deno.test("gql: persistent 401 → error after one retry", async () => {
    const c = client();
    handler = () => json({}, 401);
    await assertRejects(() => c.gql("x", Q), WafApiError, "HTTP 401");
    assertEquals(logins, 2);
});

Deno.test("gql: token renewed before it expires", async () => {
    const c = client();
    handler = () => data({ a: 1 });
    c._setTokenForTests("old", Date.now() + 60_000); // < 2 min left
    await c.gql("x", Q);
    assertEquals(logins, 1);
    c._setTokenForTests("fresh", Date.now() + 20 * 60_000);
    await c.gql("x", Q);
    assertEquals(logins, 1);
});

Deno.test("gql: timeout → retried for queries, then error", async () => {
    const c = client({ timeoutMs: 200, queryRetries: 1 });
    handler = async () => { await new Promise((r) => setTimeout(r, 600)); return data({}); };
    await assertRejects(() => c.gql("x", Q), WafApiError, "request failed");
    assertEquals(calls.length, 2);
    await new Promise((r) => setTimeout(r, 700)); // let the slow handlers finish
});

Deno.test("login: bad credentials → error", async () => {
    const c = client();
    loginStatus = 403;
    await assertRejects(() => c.gql("x", Q), WafApiError, "login failed");
});

// --- tasks -----------------------------------------------------------------------
Deno.test("waitForTask: transient polling errors are tolerated, never taken as 'done'", async () => {
    const c = client();
    let n = 0;
    handler = () => {
        n++;
        if (n <= 2) return json({ errors: [{ message: "temporary" }] });
        if (n <= 4) return data({ getTask: { id: "t", status: "InProgress" } });
        return data({ getTask: { id: "t", status: "Succeeded" } });
    };
    const t = await c.waitForTask("t", { intervalMs: 5 });
    assertEquals(t.status, "Succeeded");
});

Deno.test("waitForTask: persistent errors → throws (does not return as finished)", async () => {
    const c = client();
    handler = () => json({ errors: [{ message: "task service down" }] });
    await assertRejects(() => c.waitForTask("t", { intervalMs: 5, maxConsecutiveErrors: 3 }), WafApiError, "giving up");
});

Deno.test("waitForTask: timeout → throws", async () => {
    const c = client();
    handler = () => data({ getTask: { id: "t", status: "InProgress" } });
    await assertRejects(() => c.waitForTask("t", { intervalMs: 10, timeoutMs: 100 }), WafApiError, "still not finished");
});

// --- publish / enforce -------------------------------------------------------------
function tenant(opts: { draft: number; unenforced: number; publish?: any; enforce?: any }): Handler {
    return (op, vars) => {
        switch (op) {
            case "sessionStatus": return data({ sessionStatus: { numberOfChanges: opts.draft } });
            case "getUnenforcedPublishedSessions": return data({ getUnenforcedPublishedSessions: Array(opts.unenforced).fill({ id: "s" }) });
            case "asyncPublishChanges": return data({ asyncPublishChanges: "pub-task" });
            case "enforcePolicy": return data({ enforcePolicy: { id: "enf-task", status: "InProgress" } });
            case "Task":
                return data({ getTask: vars.id === "pub-task"
                    ? { id: "pub-task", type: "PublishPolicy", status: "Succeeded", taskData: { publishData: { isValid: true, errors: [], warnings: [] } }, ...opts.publish }
                    : { id: "enf-task", type: "EnforcePolicy", status: "Succeeded", ...opts.enforce } });
            default: return data({});
        }
    };
}
const mutations = () => calls.filter((c) => c === "asyncPublishChanges" || c === "enforcePolicy");

Deno.test("publishAndEnforce: nothing pending → no publish, no enforce", async () => {
    const c = client();
    handler = tenant({ draft: 0, unenforced: 0 });
    const r = await c.publishAndEnforce();
    assert(r.ok && !r.published && !r.enforced);
    assertEquals(mutations(), []);
});

Deno.test("publishAndEnforce: draft → publish, wait, then enforce (in that order)", async () => {
    const c = client();
    handler = tenant({ draft: 3, unenforced: 0 });
    const r = await c.publishAndEnforce();
    assert(r.ok && r.published && r.enforced);
    assertEquals(mutations(), ["asyncPublishChanges", "enforcePolicy"]);
    assert(calls.indexOf("Task") < calls.indexOf("enforcePolicy"), "publish task awaited before enforce");
});

Deno.test("publishAndEnforce: only published-not-enforced → enforce only", async () => {
    const c = client();
    handler = tenant({ draft: 0, unenforced: 1 });
    const r = await c.publishAndEnforce();
    assert(r.ok && !r.published && r.enforced);
    assertEquals(mutations(), ["enforcePolicy"]);
});

Deno.test("publishAndEnforce: --force with nothing pending → enforce", async () => {
    const c = client();
    handler = tenant({ draft: 0, unenforced: 0 });
    const r = await c.publishAndEnforce({ force: true });
    assert(r.ok && r.enforced);
    assertEquals(mutations(), ["enforcePolicy"]);
});

Deno.test("publishAndEnforce: publish task Failed → no enforce, ok=false", async () => {
    const c = client();
    handler = tenant({ draft: 1, unenforced: 0, publish: { status: "Failed", message: "validation failed" } });
    const r = await c.publishAndEnforce();
    assert(!r.ok && !r.published && !r.enforced);
    assertEquals(mutations(), ["asyncPublishChanges"]);
    assert(r.reason.includes("Failed"));
});

Deno.test("publishAndEnforce: publish Succeeded but isValid=false → no enforce", async () => {
    const c = client();
    handler = tenant({ draft: 1, unenforced: 0, publish: { taskData: { publishData: { isValid: false, errors: [{ message: "bad upstream" }] } } } });
    const r = await c.publishAndEnforce();
    assert(!r.ok && !r.enforced);
    assert(r.reason.includes("bad upstream"));
    assertEquals(mutations(), ["asyncPublishChanges"]);
});

Deno.test("publishAndEnforce: enforce task Failed → ok=false, published=true", async () => {
    const c = client();
    handler = tenant({ draft: 1, unenforced: 0, enforce: { status: "Failed", errorCode: "E42" } });
    const r = await c.publishAndEnforce();
    assert(!r.ok && r.published && !r.enforced);
    assert(r.reason.includes("E42"));
});

Deno.test("publishAndEnforce: cannot read pending state → ok=false, nothing done", async () => {
    const c = client();
    handler = () => json({ errors: [{ message: "down" }] });
    const r = await c.publishAndEnforce();
    assert(!r.ok);
    assertEquals(mutations(), []);
});

// --- profiles / assets ---------------------------------------------------------------
Deno.test("resolveProfile: real region wins over the YAML; unknown name → ConfigError", async () => {
    const c = client();
    handler = () => data({ getProfiles: [{ id: "p1", name: "PROD", profileType: "AppSecSaaS", region: "eu-west-1" }] });
    assertEquals(await c.resolveProfile("PROD", "us-east-1"), { id: "p1", name: "PROD", region: "eu-west-1" });
    await assertRejects(() => c.resolveProfile("NOPE"), ConfigError, "no AppSecSaaS profile");
});

Deno.test("listWebAssets: paginates past the 100-per-page limit", async () => {
    const c = client();
    const all = Array.from({ length: 150 }, (_, i) => ({ id: `a${i}`, name: `asset${i}`, assetType: "WebApplication", URLs: [{ id: "u", URL: `https://a${i}.example.com` }], upstreamURL: "https://1.1.1.1", proxySetting: [] }));
    handler = (_op, vars) => data({ getWafAssets: { assets: all.slice(vars.paging.offset, vars.paging.offset + vars.paging.limit) } });
    const assets = await c.listWebAssets();
    assertEquals(assets.length, 150);
    assertEquals(assets[149].urls, ["https://a149.example.com"]);
    assertEquals(calls.length, 2);
});

addEventListener("unload", () => server.shutdown());

// --- guardedMutation ---------------------------------------------------------
function draftMock(counts: number[], mutation: () => Response) {
    let i = 0;
    handler = (op) => (op === "sessionStatus" ? data({ sessionStatus: { numberOfChanges: counts[Math.min(i++, counts.length - 1)] } }) : mutation());
}

Deno.test("guardedMutation: success (incl. void) → not dirty, draft not even re-read", async () => {
    const c = client();
    draftMock([0, 1], () => data({ ok: true }));
    await c.guardedMutation("m", async () => { await c.gql("y", M); });
    assertEquals(c.dirty, false);
    assertEquals(calls.filter((x) => x === "sessionStatus").length, 1);
});

Deno.test("guardedMutation: failure that leaves a draft change → dirty, error rethrown", async () => {
    const c = client();
    draftMock([3, 4], () => json({ errors: [{ message: "This is embarrassing" }] }));
    await assertRejects(() => c.guardedMutation("link", () => c.gql("y", M)), WafApiError, "embarrassing");
    assertEquals(c.dirty, true);
});

Deno.test("guardedMutation: clean failure (draft unchanged) → not dirty", async () => {
    const c = client();
    draftMock([2, 2], () => json({ errors: [{ message: "Domain x not found" }] }));
    assertEquals(await c.guardedMutation("link", () => c.tryGql("y", M)), null);
    assertEquals(c.dirty, false);
});

Deno.test("guardedMutation: draft cannot be read → dirty (fail safe)", async () => {
    const c = client({ queryRetries: 0 });
    handler = () => new Response("down", { status: 503 });
    assertEquals(await c.guardedMutation("link", () => Promise.resolve(false)), false);
    assertEquals(c.dirty, true);
});
