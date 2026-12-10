// Offline tests: certificate loading, validation and normalisation.
// Builds a throw-away PKI (root → intermediate → leaves) with the openssl
// CLI in a temp dir, so no real certificate is needed.
// Run: deno test -A tests/
import { assert, assertEquals, assertMatch, assertRejects } from "jsr:@std/assert";
import { certCovers, loadCertificate, pemBody, pemCerts } from "../upload-certificate-checkpoint-wafsaas.ts";

async function openssl(args: string[], cwd: string, stdin?: string) {
    const child = new Deno.Command("openssl", { args, cwd, stdin: stdin ? "piped" : "null", stdout: "piped", stderr: "piped" }).spawn();
    if (stdin) {
        const w = child.stdin.getWriter();
        await w.write(new TextEncoder().encode(stdin));
        await w.close();
    }
    const r = await child.output();
    if (r.code !== 0) throw new Error(`openssl ${args.join(" ")}: ${new TextDecoder().decode(r.stderr)}`);
    return new TextDecoder().decode(r.stdout);
}

const dir = await Deno.makeTempDir({ prefix: "waf-cert-test-" });
const f = (n: string) => `${dir}/${n}`;
const read = (n: string) => Deno.readTextFileSync(f(n));
const write = (n: string, s: string) => Deno.writeTextFileSync(f(n), s);

// --- PKI ---------------------------------------------------------------------
Deno.writeTextFileSync(f("ca.ext"), "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n");
Deno.writeTextFileSync(f("leaf.ext"), "basicConstraints=CA:FALSE\nsubjectAltName=DNS:*.example.test,DNS:example.test\n");
await openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "root.key", "-out", "root.pem", "-subj", "/CN=Test Root", "-days", "365", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"], dir);
await openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "int.key", "-out", "int.csr", "-subj", "/CN=Test Intermediate"], dir);
await openssl(["x509", "-req", "-in", "int.csr", "-CA", "root.pem", "-CAkey", "root.key", "-CAcreateserial", "-days", "365", "-extfile", "ca.ext", "-out", "int.pem"], dir);
async function leaf(name: string, keyArgs: string[], days: string) {
    await openssl(["req", "-new", ...keyArgs, "-nodes", "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", "/CN=*.example.test"], dir);
    await openssl(["x509", "-req", "-in", `${name}.csr`, "-CA", "int.pem", "-CAkey", "int.key", "-CAcreateserial", "-days", days, "-extfile", "leaf.ext", "-out", `${name}.pem`], dir);
}
await leaf("rsa", ["-newkey", "rsa:2048"], "90");
await leaf("ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "90");
await leaf("expired", ["-newkey", "rsa:2048"], "-1");
await leaf("soon", ["-newkey", "rsa:2048"], "10");
write("rsa_full.pem", read("rsa.pem") + read("int.pem"));
write("ec_full.pem", read("ec.pem") + read("int.pem"));
write("expired_full.pem", read("expired.pem") + read("int.pem"));
write("soon_full.pem", read("soon.pem") + read("int.pem"));
// variants
write("reversed_full.pem", read("int.pem") + read("rsa.pem"));
write("extra_full.pem", read("rsa.pem") + read("int.pem") + read("ec.pem")); // ec leaf is unrelated
write("crlf_full.pem", read("rsa_full.pem").replace(/\n/g, "\r\n"));
write("crlf.key", read("rsa.key").replace(/\n/g, "\r\n"));
write("pkcs1.key", await openssl(["rsa", "-in", "rsa.key", "-traditional"], dir));
write("ec_trad.key", (await openssl(["ecparam", "-name", "prime256v1"], dir)) + (await openssl(["ec", "-in", "ec.key"], dir)));
write("encrypted.key", await openssl(["pkey", "-in", "rsa.key", "-aes256", "-passout", "pass:x"], dir));
write("selfsigned_full.pem", read("root.pem"));
await openssl(["pkcs12", "-export", "-inkey", "rsa.key", "-in", "rsa.pem", "-certfile", "int.pem", "-passout", "pass:secret", "-out", "rsa.pfx"], dir);
await openssl(["pkcs12", "-export", "-legacy", "-inkey", "rsa.key", "-in", "rsa.pem", "-certfile", "int.pem", "-passout", "pass:secret", "-out", "legacy.pfx"], dir);
await openssl(["pkcs12", "-export", "-inkey", "rsa.key", "-in", "rsa.pem", "-certfile", "int.pem", "-passout", "pass:", "-out", "nopass.pfx"], dir);
Deno.env.set("TEST_PFX_PW", "secret");
Deno.env.set("TEST_PFX_BAD", "wrong");

const pem = (cert: string, key: string) => loadCertificate({ name: "t", domain: "a.example.test", cert_pem: f(cert), cert_key: f(key) });
const pfx = (file: string, env?: string) => loadCertificate({ name: "t", domain: "a.example.test", cert_pfx: f(file), pfx_password_env: env });
const ref = await pem("rsa_full.pem", "rsa.key");
const chainOf = (s: string) => pemCerts(s).map(pemBody).join("|");

// --- favourable ----------------------------------------------------------------
Deno.test("PEM fullchain RSA: valid, no warnings, canonical output", () => {
    assertEquals(ref.warnings, []);
    assertEquals(ref.info.names, ["*.example.test", "example.test"]);
    assertEquals(pemCerts(ref.fullchain).length, 2);
    assert(ref.key.startsWith("-----BEGIN PRIVATE KEY-----"));
    assert(!ref.fullchain.includes("\r") && !ref.key.includes("\r"));
});

Deno.test("ECDSA leaf + EC PARAMETERS/EC PRIVATE KEY key → PKCS#8", async () => {
    const c = await pem("ec_full.pem", "ec_trad.key");
    assertEquals(c.warnings, []);
    assert(c.key.startsWith("-----BEGIN PRIVATE KEY-----"));
});

Deno.test("CRLF files and PKCS#1 key are normalised to the same material", async () => {
    for (const [cert, key] of [["crlf_full.pem", "crlf.key"], ["rsa_full.pem", "pkcs1.key"]]) {
        const c = await pem(cert, key);
        assertEquals(chainOf(c.fullchain), chainOf(ref.fullchain), cert + key);
        assertEquals(pemBody(c.key), pemBody(ref.key));
    }
});

Deno.test("reversed chain is reordered (warning), unrelated certs dropped (warning)", async () => {
    const r = await pem("reversed_full.pem", "rsa.key");
    assertEquals(chainOf(r.fullchain), chainOf(ref.fullchain));
    assertMatch(r.warnings.join(), /reordered/);
    const x = await pem("extra_full.pem", "rsa.key");
    assertEquals(chainOf(x.fullchain), chainOf(ref.fullchain));
    assertMatch(x.warnings.join(), /not part of the leaf's chain/);
});

Deno.test("PFX: modern, legacy and password-less give the same material as PEM", async () => {
    for (const c of [await pfx("rsa.pfx", "TEST_PFX_PW"), await pfx("legacy.pfx", "TEST_PFX_PW"), await pfx("nopass.pfx")]) {
        assertEquals(chainOf(c.fullchain), chainOf(ref.fullchain));
        assertEquals(pemBody(c.key), pemBody(ref.key));
        assertEquals(c.warnings, []);
    }
});

Deno.test("warnings: leaf only, self-signed, expires soon", async () => {
    assertMatch((await pem("rsa.pem", "rsa.key")).warnings.join(), /no intermediate certificates/);
    assertMatch((await pem("selfsigned_full.pem", "root.key")).warnings.join(), /self-signed/);
    assertMatch((await pem("soon_full.pem", "soon.key")).warnings.join(), /expires in \d+ days/);
});

// --- unfavourable --------------------------------------------------------------
Deno.test("rejects: key does not match, expired, encrypted key, no cert, no key", async () => {
    await assertRejects(() => pem("rsa_full.pem", "ec.key"), Error, "does not match");
    await assertRejects(() => pem("expired_full.pem", "expired.key"), Error, "expired");
    await assertRejects(() => pem("rsa_full.pem", "encrypted.key"), Error, "passphrase");
    await assertRejects(() => pem("rsa.key", "rsa.key"), Error, "no PEM certificate");
    await assertRejects(() => pem("rsa_full.pem", "rsa_full.pem"), Error, "no PEM private key");
    await assertRejects(() => pem("missing.pem", "rsa.key"), Error);
});

Deno.test("rejects: PFX wrong password, password env var not set, no material", async () => {
    await assertRejects(() => pfx("rsa.pfx", "TEST_PFX_BAD"), Error, "openssl pkcs12 failed");
    await assertRejects(() => pfx("rsa.pfx", "TEST_PFX_UNSET"), Error, "is not set");
    await assertRejects(() => loadCertificate({ name: "x", domain: "a.example.test" }), Error, "needs cert_pem");
});

Deno.test("certCovers: exact, single-label wildcard, case-insensitive", () => {
    const n = ["*.example.test", "example.test"];
    assert(certCovers(n, "a.example.test"));
    assert(certCovers(n, "A.Example.Test"));
    assert(certCovers(n, "example.test"));
    assert(!certCovers(n, "a.b.example.test"));
    assert(!certCovers(n, "aexample.test"));
    assert(!certCovers(n, "a.example.test.evil"));
    assert(!certCovers(["*.example.test"], "example.test"));
});

addEventListener("unload", () => {
    try { Deno.removeSync(dir, { recursive: true }); } catch { /* ignore */ }
});

Deno.test("display name: the YAML name is what the portal shows (PEM and PFX), no timestamp", async () => {
    assertEquals([ref.certFileName, ref.keyFileName], ["t", "t"]);
    const p = await pfx("rsa.pfx", "TEST_PFX_PW");
    assertEquals([p.certFileName, p.keyFileName], ["t", "t"]);
});

Deno.test("rejects: certificate entry without name", async () => {
    await assertRejects(() => loadCertificate({ name: "  ", domain: "a.example.test", cert_pem: f("rsa_full.pem"), cert_key: f("rsa.key") }), Error, "without `name`");
});
