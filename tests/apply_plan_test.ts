// Offline tests: apply.yaml planning (planApply) and certificates.yaml
// validation. Pure functions — no API, no files.
// Run: deno test -A tests/
import { assert, assertEquals, assertMatch, assertThrows } from "jsr:@std/assert";
import { type ApplyAction, type PlatformCert, planApply } from "../lib/certs.ts";
import { validateCertificatesConfig } from "../upload-certificates-checkpoint-wafsaas.ts";
import { ConfigError } from "../lib/waf-api.ts";

const NOW = new Date("2026-12-10T12:00:00Z");
const issued = (exp: string) => [{ region: "eu-west-1", status: "ISSUED", expirationDate: exp }, { region: "us-east-1", status: "ISSUED", expirationDate: exp }];

const PLATFORM: PlatformCert[] = [
    { certificateId: "w1", certificateType: "BYOC", certificateFileName: "wild-2027", SAN: ["*.example.com", "example.com"], domains: ["a.example.com"], certificates: issued("2027-03-10T09:00:00") },
    { certificateId: "w0", certificateType: "BYOC", certificateFileName: "wild-2026", SAN: ["*.example.com"], domains: ["b.example.com"], certificates: issued("2027-01-10T09:00:00") },
    { certificateId: "p1", certificateType: "BYOC", certificateFileName: "fullchain.pem_06-May-2026_20:24:34", SAN: ["*.example.com"], domains: [], certificates: issued("2026-08-04T19:18:33") },
    { certificateId: "s1", certificateType: "BYOC", certificateFileName: "shop-only", SAN: ["shop.example.com"], domains: [], certificates: issued("2027-03-10T09:00:00") },
    { certificateId: "c1", certificateType: "CPManaged", certificateFileName: "cpm-cert", SAN: ["c.example.com"], domains: ["c.example.com"], certificates: issued("2027-03-10T09:00:00") },
    { certificateId: "v1", certificateType: "BYOC", certificateFileName: "pending", SAN: ["*.example.com"], domains: [], certificates: [{ region: "eu-west-1", status: "PENDING_VALIDATION" }] },
    { certificateId: "d1", certificateType: "BYOC", certificateFileName: "dup", SAN: ["*.example.com"], domains: [], certificates: issued("2027-03-10T09:00:00") },
    { certificateId: "d2", certificateType: "BYOC", certificateFileName: "dup", SAN: ["*.example.com"], domains: [], certificates: issued("2027-03-10T09:00:00") },
];
const ASSETS = new Set(["a.example.com", "b.example.com", "c.example.com", "shop.example.com", "deep.x.example.com"]);
const plan = (raw: unknown, assets: Set<string> | null = ASSETS) => planApply(raw, PLATFORM, assets, NOW);
const reason = (a: ApplyAction) => (a.kind === "error" ? a.reason : `(${a.kind})`);

Deno.test("planApply: link by portal name, replacing the current certificate", () => {
    const [a] = plan([{ domain: "b.example.com", certificate: "wild-2027" }]);
    assertEquals(a.kind, "link");
    if (a.kind === "link") {
        assertEquals(a.cert.certificateId, "w1");
        assertEquals(a.replaces.map((c) => c.certificateId), ["w0"]);
    }
});

Deno.test("planApply: link by certificate_id; domain is normalised (case, trailing dot)", () => {
    const [a] = plan([{ domain: "Shop.Example.com.", certificate_id: "s1" }]);
    assertEquals(a.kind, "link");
    assertEquals(a.domain, "shop.example.com");
});

Deno.test("planApply: already linked → skip (idempotent re-run)", () => {
    assertEquals(plan([{ domain: "a.example.com", certificate: "wild-2027" }])[0].kind, "skip");
});

Deno.test("planApply: name uploaded from the portal (with its timestamp) works", () => {
    // p1 is expired, so it must be refused — but it was FOUND by its portal name.
    assertMatch(reason(plan([{ domain: "b.example.com", certificate: "fullchain.pem_06-May-2026_20:24:34" }])[0]), /expired on 2026-08-04/);
});

Deno.test("planApply: unfavourable cases are errors, never sent to the API", () => {
    const cases: [unknown, RegExp][] = [
        [{ certificate: "wild-2027" }, /domain is required/],
        [{ domain: "https://a.example.com", certificate: "wild-2027" }, /hostname, not a URL/],
        [{ domain: "bad_host!", certificate: "wild-2027" }, /not a valid hostname/],
        [{ domain: "a.example.com" }, /exactly one of/],
        [{ domain: "a.example.com", certificate: "wild-2027", certificate_id: "w1" }, /exactly one of/],
        [{ domain: "nope.example.com", certificate: "wild-2027" }, /not a domain of any asset/],
        [{ domain: "a.example.com", certificate: "missing" }, /no certificate named "missing"/],
        [{ domain: "a.example.com", certificate: "WILD-2027" }, /did you mean "wild-2027"\? names are case-sensitive/],
        [{ domain: "a.example.com", certificate_id: "00000000-0000-0000-0000-000000000000" }, /no certificate with id/],
        [{ domain: "a.example.com", certificate: "dup" }, /2 certificates are named "dup" — use certificate_id/],
        [{ domain: "c.example.com", certificate: "cpm-cert" }, /CPManaged certificate/],
        [{ domain: "a.example.com", certificate: "shop-only" }, /does not cover a\.example\.com/],
        [{ domain: "deep.x.example.com", certificate: "wild-2027" }, /does not cover/], // wildcard = one label
        [{ domain: "a.example.com", certificate: "pending" }, /not ISSUED \(eu-west-1: PENDING_VALIDATION\)/],
    ];
    for (const [entry, re] of cases) {
        const [a] = plan([entry]);
        assertEquals(a.kind, "error", JSON.stringify(entry));
        assertMatch(reason(a), re, JSON.stringify(entry));
    }
});

Deno.test("planApply: same domain twice → second one is an error; others unaffected", () => {
    const r = plan([
        { domain: "b.example.com", certificate: "wild-2027" },
        { domain: "b.example.com", certificate: "wild-2026" },
        { domain: "shop.example.com", certificate: "shop-only" },
    ]);
    assertEquals(r.map((a) => a.kind), ["link", "error", "link"]);
    assertMatch(reason(r[1]), /more than once/);
});

Deno.test("planApply: without the asset list the domain check is skipped", () => {
    assertEquals(plan([{ domain: "nope.example.com", certificate: "wild-2027" }], null)[0].kind, "link");
});

Deno.test("planApply: apply: not a list", () => {
    const r = plan({ domain: "a" });
    assertEquals(r.length, 1);
    assert(r[0].kind === "error" && /must be a list/.test(r[0].reason));
});

// --- certificates.yaml ----------------------------------------------------------
Deno.test("validateCertificatesConfig: valid list", () => {
    assertEquals(validateCertificatesConfig({ certificates: [{ name: "a" }, { name: "b" }] }).length, 2);
});

Deno.test("validateCertificatesConfig: old format, empty, duplicate names → ConfigError", () => {
    assertThrows(() => validateCertificatesConfig({ certificates: [{ name: "a" }], apply: [] }), ConfigError, "Move the `apply:` entries to apply.yaml");
    assertThrows(() => validateCertificatesConfig({ urls: [] }), ConfigError, "no longer supported");
    assertThrows(() => validateCertificatesConfig({ certificates: [] }), ConfigError, "non-empty list");
    assertThrows(() => validateCertificatesConfig({}), ConfigError, "non-empty list");
    assertThrows(() => validateCertificatesConfig({ certificates: [{ name: "a" }, { name: " a " }] }), ConfigError, 'duplicate certificate name "a"');
});
