// Offline tests: assets.yaml validation and plan building.
// Run: deno test -A tests/
import { assert, assertEquals, assertMatch, assertThrows } from "jsr:@std/assert";
import { buildPlan, currentHost, normalizeUrl, validateAssets } from "../deploy-assets-checkpoint-waf-saas.ts";
import type { WebAsset } from "../lib/waf-api.ts";

const ok = (over: Record<string, unknown> = {}) => ({
    name: "app1",
    domain: "https://app1.example.com",
    owncertificate: true,
    upstream: "https://10.0.0.1",
    ...over,
});

Deno.test("normalizeUrl: canonical forms", () => {
    assertEquals(normalizeUrl("https://WWW.Example.com/", "d"), "https://www.example.com");
    assertEquals(normalizeUrl(" https://example.com ", "d"), "https://example.com");
    assertEquals(normalizeUrl("https://example.com:8443/app/", "d"), "https://example.com:8443/app");
    assertEquals(normalizeUrl("http://10.0.0.1", "u"), "http://10.0.0.1");
});

Deno.test("normalizeUrl: rejects bad input", () => {
    for (const bad of ["example.com", "ftp://example.com", "https://", "https://u:p@example.com", "https://example.com/?a=1", "https://example.com/#x", "not a url"]) {
        assertThrows(() => normalizeUrl(bad, "domain"), Error, undefined, bad);
    }
});

Deno.test("validateAssets: valid entry, comma string and list forms", () => {
    const r = validateAssets([
        ok(),
        ok({ name: "app2", domain: "https://a.example.com , https://b.example.com/" }),
        ok({ name: "app3", domain: ["https://c.example.com", "https://d.example.com"], owncertificate: false, host: "internal.example.com" }),
    ]);
    assertEquals(r.errors, []);
    assertEquals(r.assets.length, 3);
    assertEquals(r.assets[1].urls, ["https://a.example.com", "https://b.example.com"]);
    assertEquals(r.assets[2].ownCertificate, false);
    assertEquals(r.assets[2].host, "internal.example.com");
});

Deno.test("validateAssets: every kind of invalid entry is reported and skipped", () => {
    const r = validateAssets([
        ok(),                                                     // valid
        ok({ name: "" }),                                         // no name
        ok({ name: "nodomain", domain: "" }),                     // no domain
        ok({ name: "baddomain", domain: "app.example.com" }),     // no scheme
        ok({ name: "badcert", owncertificate: "true" }),          // string, not boolean
        ok({ name: "nocert", owncertificate: undefined }),        // missing
        ok({ name: "noup", upstream: "" }),                       // no upstream
        ok({ name: "badup", upstream: "10.0.0.1" }),              // no scheme
        ok({ name: "badhost", host: "https://x.example.com" }),   // host with scheme
        ok({ name: "app1", domain: "https://other.example.com" }), // duplicate name
        ok({ name: "dupurl", domain: "https://APP1.example.com/" }), // duplicate URL (normalised)
        "not a mapping",
    ]);
    assertEquals(r.assets.map((a) => a.name), ["app1"]);
    assertEquals(r.errors.length, 11);
    const all = r.errors.join("\n");
    for (const re of [/name is required/, /domain is required/, /not a valid URL/, /owncertificate must be true/, /upstream is required/, /host .* must be a hostname/, /duplicate name/, /also used by asset "app1"/, /must be a mapping/]) {
        assertMatch(all, re);
    }
});

Deno.test("validateAssets: empty or missing list", () => {
    assertEquals(validateAssets(undefined).errors.length, 1);
    assertEquals(validateAssets([]).errors.length, 1);
});

const existing = (over: Partial<WebAsset> = {}): WebAsset => ({
    id: "id-1",
    name: "app1",
    assetType: "WebApplication",
    urls: ["https://app1.example.com"],
    upstream: "https://10.0.0.1",
    proxySetting: [],
    ...over,
});

Deno.test("currentHost: reads isSetHeader + setHeader", () => {
    assertEquals(currentHost(existing()), undefined);
    assertEquals(currentHost(existing({ proxySetting: [{ id: "1", key: "isSetHeader", value: "true" }, { id: "2", key: "setHeader", value: "Host:int.example.com" }] })), "int.example.com");
    assertEquals(currentHost(existing({ proxySetting: [{ id: "1", key: "isSetHeader", value: "false" }, { id: "2", key: "setHeader", value: "Host:int.example.com" }] })), undefined);
});

Deno.test("buildPlan: create / skip / drift / host-update / conflict", () => {
    const { assets } = validateAssets([
        ok({ name: "new1", domain: "https://new1.example.com" }),
        ok({ name: "app1" }),                                                     // identical → skip
        ok({ name: "app2", domain: "https://app2.example.com", upstream: "https://10.9.9.9" }), // drift → skip + note
        ok({ name: "app3", domain: "https://app3.example.com", host: "int.example.com" }),     // host missing → host-update
        ok({ name: "app4", domain: "https://app4.example.com", host: "int.example.com" }),     // host already set → skip
        ok({ name: "clash", domain: "https://LEGACY.example.com/" }),             // URL owned by tenant asset "legacy" → conflict
    ]);
    const tenant = [
        existing(),
        existing({ id: "id-2", name: "app2", urls: ["https://app2.example.com"] }),
        existing({ id: "id-3", name: "app3", urls: ["https://app3.example.com"] }),
        existing({ id: "id-5", name: "legacy", urls: ["https://legacy.example.com"] }),
        existing({ id: "id-4", name: "app4", urls: ["https://app4.example.com"], proxySetting: [{ id: "1", key: "isSetHeader", value: "true" }, { id: "2", key: "setHeader", value: "Host:int.example.com" }] }),
    ];
    const plan = buildPlan(assets, tenant);
    assertEquals(plan.map((p) => `${p.asset.name}:${p.kind}`), [
        "new1:create", "app1:skip", "app2:skip", "app3:host-update", "app4:skip", "clash:conflict",
    ]);
    const drift = plan[2];
    assert(drift.kind === "skip" && drift.notes.some((n) => /upstream differs/.test(n)));
    const clash = plan[5];
    assert(clash.kind === "conflict" && /belongs to asset "legacy"/.test(clash.reason));
});
