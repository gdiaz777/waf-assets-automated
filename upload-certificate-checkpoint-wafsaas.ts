// ============================================================================
// upload-certificate-checkpoint-wafsaas.ts
// ----------------------------------------------------------------------------
// Manages BYOC SSL/TLS certificates in Check Point CloudGuard WAF SaaS /
// Infinity Next. Two independent operations, selectable from the CLI:
//
//   upload  → creates certificate objects (createSaasCertificate) from the
//             `certificates:` section of certificates.yaml. PEM or PFX.
//             Does NOT link them to any asset.
//   apply   → links certificates to asset domains (linkSaasCertificate) from
//             the `apply:` section. Works with certificates uploaded in the
//             same run, in a previous run, or from the portal ("reuse an
//             existing certificate").
//   all     → upload, then apply (default).
//
// Usage:
//   dotenvx run -- deno run -A upload-certificate-checkpoint-wafsaas.ts [upload|apply|all] [--no-enforce]
//
// Enforcement: publish + enforce runs ONCE at the end of the run, only if
// something changed. --no-enforce skips it, so several runs (e.g. upload
// now, apply later) can be grouped under a single enforce — run
// enforce-checkpoint-wafsaas.ts afterwards.
//
// Flow verified against portal HAR captures (Dec 2026), PEM and PFX:
//   getPublicKey → createSaasCertificate → linkSaasCertificate (domain A)
//   → [reuse] listSaasCertificates(domain B) → linkSaasCertificate (domain B)
//   → asyncPublishChanges → getTask(publish) until Succeeded → enforcePolicy
// For PFX the portal converts to PEM in the browser; the API payload is the
// same as for PEM. This script does the conversion with the openssl CLI.
//
// Security model: the private key NEVER travels in clear. It is encrypted
// locally with AES-CBC; the AES key is encrypted with the RSA-OAEP public
// key the backend hands out (hybrid encryption).
// ============================================================================

import { encode as encodeBase64 } from "https://deno.land/std@0.208.0/encoding/base64.ts";
import { parse as parseYaml } from "jsr:@std/yaml";

// Infinity Portal WAF GraphQL endpoint (the double slash is intentional).
const WAF_GRAPHQL_URL = "https://cloudinfra-gw.portal.checkpoint.com/app/waf//graphql";

const PROFILE_TYPES = ["Docker", "CloudGuardAppSecGateway", "Embedded", "Kubernetes", "AppSecSaaS"];

// Global process state. Filled in inside main() and reused across functions.
let wafSession: any = null;     // Login response (contains the JWT in data.token).
let tokenExpiresAt = 0;          // ms epoch. The JWT lasts 30 min; long batches outlive it.
let PROFILE: string | null = null;       // Target AppSecSaaS profile name.
let REGION: string | null = null;        // Profile region.
let PROFILE_PID: string | null = null;   // Profile UUID.
let FILEPATH: string | null = null;      // Output log path with timestamp.

// ----------------------------------------------------------------------------
// Types
// ----------------------------------------------------------------------------

// Entry of the `certificates:` section.
interface CertificateEntry {
    name: string;              // Local identifier, referenced from `apply:`.
    domain: string;            // Existing asset domain covered by the cert (required by createSaasCertificate).
    cert_pem?: string;         // PEM: fullchain (leaf + intermediates).
    cert_key?: string;         // PEM: private key without passphrase.
    cert_pfx?: string;         // PFX/P12 alternative to cert_pem + cert_key.
    pfx_password_env?: string; // Env var holding the PFX password (keeps it out of the YAML).
}

// Entry of the `apply:` section.
interface ApplyEntry {
    domain: string;            // Asset domain to link.
    certificate?: string;      // `name` of an entry in `certificates:`.
    certificate_id?: string;   // Or an explicit certificateId already on the platform.
}

// Certificate material loaded from disk, normalised to PEM.
interface LoadedCert {
    fullchain: string;    // Leaf + intermediates, PEM.
    leaf: string;         // Leaf only, normalised (used to find it on the platform).
    key: string;          // Private key, PEM.
    certFileName: string; // Names shown in the portal (same convention as the UI).
    keyFileName: string;
    info: CertInfo;       // Parsed leaf.
    warnings: string[];   // Non-blocking findings of the local validation.
}

// Parsed leaf certificate.
interface CertInfo {
    subject: string;
    issuer: string;
    notBefore: Date;
    notAfter: Date;
    names: string[];      // SAN DNS names (CN if there is no SAN), lower case.
}

// ----------------------------------------------------------------------------
// Generic helpers
// ----------------------------------------------------------------------------

async function loadConfig(filename: string) {
    const configText = await Deno.readTextFile(filename);
    try {
        return parseYaml(configText);
    } catch (error) {
        console.error("Error parsing YAML:", error);
        return null;
    }
}

// Append to the run log (errors ignored so logging never breaks the flow).
async function log(line: string) {
    console.log(line);
    if (!FILEPATH) return;
    try {
        await Deno.writeTextFile(FILEPATH, line + "\n", { append: true });
    } catch (_error) { /* ignore */ }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// POSTs a GraphQL operation. Returns `data`, or null on HTTP/GraphQL error
// (the API can answer 200 OK with `errors`).
async function gql(operationName: string, query: string, variables: Record<string, unknown> = {}, retried = false): Promise<any> {
    // Renew the JWT 2 minutes before it expires (and once more on a 401).
    if (wafSession && Date.now() > tokenExpiresAt - 120_000) await relogin();
    const token = wafSession?.data?.token;
    try {
        const response = await fetch(WAF_GRAPHQL_URL, {
            method: "POST",
            headers: {
                "Authorization": `Bearer ${token}`,
                "Content-Type": "application/json",
            },
            body: JSON.stringify({ operationName, variables, query }),
        });
        const text = await response.text();
        let body: any = null;
        try { body = JSON.parse(text); } catch { /* not JSON */ }
        if (response.status === 401 && !retried) {
            console.warn(`${operationName}: HTTP 401 — renewing token and retrying`);
            tokenExpiresAt = 0;
            return await gql(operationName, query, variables, true);
        }
        if (!response.ok) {
            console.error(`${operationName} failed. HTTP ${response.status}:`, body ?? text);
            return null;
        }
        if (body?.errors) {
            console.error(`${operationName} returned errors:`, JSON.stringify(body.errors));
            return null;
        }
        return body?.data ?? null;
    } catch (error) {
        console.error(`${operationName} request error:`, error);
        return null;
    }
}

// ----------------------------------------------------------------------------
// Auth and profile
// ----------------------------------------------------------------------------

async function wafLogin(url: string, clientId: string, accessKey: string) {
    try {
        const response = await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ clientId, accessKey }),
        });
        if (response.ok) {
            const session = await response.json();
            const ttl = Number(session?.data?.expiresIn ?? 1800);
            tokenExpiresAt = Date.now() + ttl * 1000;
            console.log(`Login successful (token valid ${Math.round(ttl / 60)} min)`);
            return session;
        }
        console.error("Login failed with status:", response.status);
        console.error("Error details:", await response.text());
    } catch (error) {
        console.error("Error during WAF login:", error);
    }
    return null;
}

async function relogin() {
    const session = await wafLogin(Deno.env.get("WAFAUTHURL")!, Deno.env.get("WAFKEY")!, Deno.env.get("WAFSECRET")!);
    if (session) wafSession = session;
}

// Resolves the profile UUID from its name (PROFILE).
async function wafProfiles() {
    const data = await gql(
        "ProfilesName",
        "query ProfilesName($matchSearch: String, $filters: ProfileFilter, $paging: Paging, $sortBy: SortBy) {\n  getProfiles(\n    matchSearch: $matchSearch\n    filters: $filters\n    paging: $paging\n    sortBy: $sortBy\n  ) {\n    id\n    name\n    __typename\n  }\n}\n",
    );
    const profiles = data?.getProfiles?.map((p: any) => ({ id: p.id, name: p.name })) ?? [];
    const match = profiles.find((p: any) => p.name === PROFILE);
    if (match) {
        console.log(`Matching profile found: ${match.name} with ID ${match.id}`);
        return match.id;
    }
    console.error(`No profile found with the name "${PROFILE}". Available:`, profiles.map((p: any) => p.name));
    return null;
}

// ----------------------------------------------------------------------------
// Publish / enforce
// ----------------------------------------------------------------------------

// Publishes pending changes (asynchronous). Returns the publish task id.
async function asyncPublishChanges(): Promise<string | null> {
    const data = await gql(
        "asyncPublishChanges",
        "mutation asyncPublishChanges($profileTypes: [ProfileType!], $skipNginxValidation: Boolean) {\n  asyncPublishChanges(\n    profileTypes: $profileTypes\n    skipNginxValidation: $skipNginxValidation\n  )\n}\n",
        { profileTypes: PROFILE_TYPES },
    );
    return data?.asyncPublishChanges ?? null;
}

// Pushes the published policy to the enforcement points. Returns a Task.
async function enforcePolicy() {
    const data = await gql(
        "enforcePolicy",
        "mutation enforcePolicy($profilesIds: [ID!], $profileTypes: [ProfileType!]) {\n  enforcePolicy(profilesIds: $profilesIds, profileTypes: $profileTypes) {\n    id\n    tenantId\n    type\n    status\n    startTime\n    endTime\n    message\n    errorCode\n    referenceId\n    __typename\n  }\n}\n",
        { profilesIds: [], profileTypes: PROFILE_TYPES },
    );
    return data?.enforcePolicy ?? null;
}

async function getTask(taskId: string) {
    const data = await gql(
        "Task",
        "query Task($id: ID!) {\n  getTask(id: $id) {\n    id\n    type\n    status\n    message\n    errorCode\n    taskData {\n      publishData {\n        isValid\n        errors { message }\n        warnings { message }\n        isNginxErrors\n      }\n    }\n  }\n}\n",
        { id: taskId },
    );
    return data?.getTask ?? null;
}

// Polls a task until it leaves InProgress (or the timeout expires).
async function waitForTask(taskId: string, timeoutMs = 10 * 60_000, intervalMs = 2000) {
    console.log("Waiting for task:", taskId);
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const task = await getTask(taskId);
        const status = task?.status;
        console.log(`Task ${task?.type ?? ""} status:`, status);
        if (status && status !== "InProgress") return task;
        await sleep(intervalMs);
    }
    console.error(`Task ${taskId} did not finish within ${timeoutMs / 1000}s`);
    return null;
}

// Same sequence as the portal: publish → wait for the PublishPolicy task to
// succeed (validation) → enforce → wait for the EnforcePolicy task.
// Enforcing before the publish task finishes enforces the OLD state and
// leaves the cert in "Certificate issued. Enforce policy to proceed".
async function publishAndEnforce(): Promise<boolean> {
    await log("Publishing changes...");
    const publishTaskId = await asyncPublishChanges();
    if (!publishTaskId) {
        await log("Publish failed (no task id)");
        return false;
    }
    const publishTask = await waitForTask(publishTaskId);
    const publishData = publishTask?.taskData?.publishData;
    if (publishTask?.status !== "Succeeded" || publishData?.isValid === false) {
        await log(`Publish did not succeed: status=${publishTask?.status} message=${publishTask?.message ?? ""} errors=${JSON.stringify(publishData?.errors ?? [])}`);
        return false;
    }
    if (publishData?.warnings?.length) {
        await log(`Publish warnings: ${JSON.stringify(publishData.warnings)}`);
    }

    await log("Enforcing policy...");
    const enforce = await enforcePolicy();
    if (!enforce?.id) {
        await log("Enforce failed (no task id)");
        return false;
    }
    const enforceTask = await waitForTask(enforce.id);
    await log(`Enforce finished: ${enforceTask?.status ?? "unknown"}`);
    return enforceTask?.status === "Succeeded";
}

// Discards the tenant draft. Rollback when publish fails.
async function discardChanges() {
    const data = await gql("discardChanges", "mutation discardChanges {\n  discardChanges\n}\n");
    console.log("discardChanges:", data?.discardChanges);
    return data?.discardChanges ?? null;
}

// ----------------------------------------------------------------------------
// Certificate material
// ----------------------------------------------------------------------------

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const PEM_KEY_RE = /-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/;

function pemCerts(text: string): string[] {
    return text.match(PEM_CERT_RE) ?? [];
}

// Base64 body of a PEM block without headers or whitespace — stable key to
// compare a local cert with the copy stored on the platform.
function pemBody(pem: string): string {
    return pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
}

function basename(path: string): string {
    return path.split(/[\\/]/).pop() ?? path;
}

// Generates the timestamp suffix in the format the portal uses for the
// cert/key file names (e.g. "10-Dec-2026_11:38:40").
function portalTimestamp(): string {
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const d = new Date();
    const p = (n: number) => String(n).padStart(2, "0");
    return `${p(d.getDate())}-${months[d.getMonth()]}-${d.getFullYear()}_${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

// Runs the openssl CLI. `input` goes through stdin, so key material never
// appears in the process list.
async function runOpenssl(
    args: string[],
    env: Record<string, string> = {},
    input?: string,
): Promise<{ ok: boolean; out: string; err: string }> {
    const child = new Deno.Command("openssl", {
        args,
        env,
        stdin: input === undefined ? "null" : "piped",
        stdout: "piped",
        stderr: "piped",
    }).spawn();
    if (input !== undefined) {
        const writer = child.stdin.getWriter();
        await writer.write(new TextEncoder().encode(input));
        await writer.close();
    }
    const { code, stdout, stderr } = await child.output();
    return { ok: code === 0, out: new TextDecoder().decode(stdout), err: new TextDecoder().decode(stderr) };
}

// Parses the leaf certificate with openssl.
async function inspectLeaf(leafPem: string): Promise<CertInfo> {
    const r = await runOpenssl(
        ["x509", "-noout", "-subject", "-issuer", "-startdate", "-enddate", "-ext", "subjectAltName", "-nameopt", "RFC2253", "-dateopt", "iso_8601"],
        {},
        leafPem,
    );
    if (!r.ok) throw new Error(`unreadable certificate: ${r.err.trim()}`);
    const field = (k: string) => r.out.match(new RegExp(`^${k}=(.*)$`, "m"))?.[1]?.trim() ?? "";
    const date = (k: string) => new Date(field(k).replace(" ", "T"));
    const subject = field("subject");
    let names = [...r.out.matchAll(/DNS:([^,\s]+)/g)].map((m) => m[1].toLowerCase());
    if (names.length === 0) {
        const cn = subject.match(/(?:^|,)CN=([^,]+)/)?.[1];
        if (cn) names = [cn.toLowerCase()];
    }
    return { subject, issuer: field("issuer"), notBefore: date("notBefore"), notAfter: date("notAfter"), names };
}

// Public key (SPKI PEM) of a certificate or of a private key.
async function publicKeyOf(pem: string, isKey: boolean): Promise<string> {
    const args = isKey ? ["pkey", "-pubout", "-passin", "pass:"] : ["x509", "-noout", "-pubkey"];
    const r = await runOpenssl(args, {}, pem);
    if (!r.ok) throw new Error(`unreadable ${isKey ? "private key" : "certificate"}: ${r.err.trim()}`);
    return pemBody(r.out);
}

// True if one of the certificate names covers `domain` (exact, or a
// wildcard matching exactly one label, as TLS clients do).
function certCovers(names: string[], domain: string): boolean {
    const d = domain.toLowerCase().replace(/\.$/, "");
    return names.some((n) => {
        if (n === d) return true;
        if (!n.startsWith("*.")) return false;
        const suffix = n.slice(1); // ".example.com"
        if (!d.endsWith(suffix)) return false;
        const label = d.slice(0, d.length - suffix.length);
        return label.length > 0 && !label.includes(".");
    });
}

// Local pre-flight + normalisation. The backend does NOT catch most of
// these: it accepts self-signed certificates and keys that do not match, and
// answers an expired certificate with an opaque "This is embarrassing" error.
//   - The leaf is the certificate whose public key matches the private key,
//     wherever it is in the file; the chain is rebuilt leaf → issuer → … so a
//     fullchain in the wrong order still works. Unrelated certs are dropped.
//   - Output is canonical: LF line endings, key in PKCS#8 (what the portal
//     sends for PFX uploads), whatever the input (CRLF, PKCS#1 "RSA PRIVATE
//     KEY", "EC PRIVATE KEY" with EC PARAMETERS, …).
// Throws on blocking problems; returns warnings for the rest.
async function prepareMaterial(certText: string, keyText: string, source: string) {
    const certs = pemCerts(certText.replace(/\r/g, ""));
    if (certs.length === 0) throw new Error(`${source}: no PEM certificate found`);

    const k = await runOpenssl(["pkey", "-passin", "pass:"], {}, keyText.replace(/\r/g, ""));
    if (!k.ok) throw new Error(`${source}: unreadable private key: ${k.err.trim()}`);
    const key = k.out;
    const keyPub = await publicKeyOf(key, true);

    const parsed: { pem: string; info: CertInfo; pub: string }[] = [];
    for (const pem of certs) parsed.push({ pem, info: await inspectLeaf(pem), pub: await publicKeyOf(pem, false) });
    const leafIdx = parsed.findIndex((c) => c.pub === keyPub);
    if (leafIdx < 0) throw new Error(`${source}: the private key does not match any certificate in the file`);

    const warnings: string[] = [];
    const chain = [parsed[leafIdx]];
    const rest = parsed.filter((_, i) => i !== leafIdx);
    for (;;) {
        const cur = chain[chain.length - 1];
        if (cur.info.subject === cur.info.issuer) break; // reached a root
        const i = rest.findIndex((c) => c.info.subject === cur.info.issuer);
        if (i < 0) break;
        chain.push(rest.splice(i, 1)[0]);
    }
    if (rest.length) warnings.push(`${source}: ${rest.length} certificate(s) not part of the leaf's chain — ignored`);
    if (chain.some((c, i) => c !== parsed[i])) warnings.push(`${source}: certificates were not in leaf → intermediate order — reordered`);

    const info = chain[0].info;
    const now = new Date();
    if (info.notAfter <= now) throw new Error(`${source}: certificate expired on ${info.notAfter.toISOString()}`);
    if (info.notBefore > now) throw new Error(`${source}: certificate not valid until ${info.notBefore.toISOString()}`);

    const selfSigned = info.subject === info.issuer;
    if (selfSigned) warnings.push(`${source}: self-signed certificate (${info.subject}) — browsers will not trust it`);
    if (chain.length === 1 && !selfSigned) {
        warnings.push(`${source}: no intermediate certificates — clients may fail to build the chain; use the fullchain`);
    }
    const days = Math.floor((info.notAfter.getTime() - now.getTime()) / 86_400_000);
    if (days < 30) warnings.push(`${source}: certificate expires in ${days} days`);

    const fullchain = chain.map((c) => c.pem).join("\n") + "\n";
    return { fullchain, leaf: pemBody(chain[0].pem), key, info, warnings };
}

// Extracts from a PFX: the leaf (-clcerts), the CA chain (-cacerts) and the
// unencrypted key (-nodes). Retries with -legacy for old RC2/3DES PFX files
// that OpenSSL 3 refuses by default. The password goes through an env var so
// it never shows up in the process list.
async function readPfx(path: string, password: string) {
    const env = { WAF_PFX_PASS: password };
    const extract = async (extra: string[]) => {
        for (const legacy of [[], ["-legacy"]]) {
            const r = await runOpenssl(["pkcs12", "-in", path, "-passin", "env:WAF_PFX_PASS", ...legacy, ...extra], env);
            if (r.ok) return r.out;
            if (legacy.length) throw new Error(`openssl pkcs12 failed for ${path}: ${r.err.trim()}`);
        }
        return "";
    };
    const leaf = pemCerts(await extract(["-clcerts", "-nokeys"]));
    const chain = pemCerts(await extract(["-cacerts", "-nokeys"]));
    const key = (await extract(["-nocerts", "-nodes"])).match(PEM_KEY_RE)?.[0];
    if (leaf.length !== 1) throw new Error(`${path}: expected 1 leaf certificate, found ${leaf.length}`);
    if (!key) throw new Error(`${path}: no private key found`);
    return { leaf: leaf[0], chain, key };
}

// Loads one `certificates:` entry from disk, normalised to PEM.
async function loadCertificate(entry: CertificateEntry): Promise<LoadedCert> {
    const ts = portalTimestamp();
    if (entry.cert_pfx) {
        const password = entry.pfx_password_env ? Deno.env.get(entry.pfx_password_env) ?? "" : "";
        if (entry.pfx_password_env && !password) {
            throw new Error(`env var ${entry.pfx_password_env} (PFX password) is not set`);
        }
        const { leaf, chain, key } = await readPfx(entry.cert_pfx, password);
        const name = `${basename(entry.cert_pfx)}_${ts}`;
        const m = await prepareMaterial([leaf, ...chain].join("\n"), key, entry.cert_pfx);
        return { ...m, certFileName: name, keyFileName: name };
    }
    if (!entry.cert_pem || !entry.cert_key) {
        throw new Error(`certificate "${entry.name}" needs cert_pem + cert_key, or cert_pfx`);
    }
    const certText = await Deno.readTextFile(entry.cert_pem);
    const keyText = await Deno.readTextFile(entry.cert_key);
    if (!PEM_KEY_RE.test(keyText)) throw new Error(`${entry.cert_key}: no PEM private key found`);
    if (/ENCRYPTED/.test(keyText)) throw new Error(`${entry.cert_key}: the private key must not have a passphrase`);
    const m = await prepareMaterial(certText, keyText, entry.cert_pem);
    return {
        ...m,
        certFileName: `${basename(entry.cert_pem)}_${ts}`,
        keyFileName: `${basename(entry.cert_key)}_${ts}`,
    };
}

// ----------------------------------------------------------------------------
// Certificate API
// ----------------------------------------------------------------------------

// RSA public key used to encrypt the local AES key. sensitiveFieldName
// "nexusCertificate" identifies the kind of secret being uploaded.
async function getEncryptionPublicKey(profileId: string, region: string) {
    const data = await gql(
        "PublicKey",
        "query PublicKey($sensitiveFieldName: String!, $profileId: ID!, $region: String!) {\n  getPublicKey(\n    sensitiveFieldName: $sensitiveFieldName\n    profileId: $profileId\n    region: $region\n  )\n}\n",
        { sensitiveFieldName: "nexusCertificate", profileId, region },
    );
    return data?.getPublicKey ?? null;
}

// Hybrid AES-CBC + RSA-OAEP encryption:
//   1. Random AES-256 key + 16-byte IV.
//   2. AES-CBC over the private key PEM.
//   3. RSA-OAEP/SHA-256 over the AES key with the backend public key.
//   4. encryptedData = base64(IV) + base64(ciphertext); encryptedKey = base64(RSA blob).
// Note: from the PEM upload form the portal encrypts the key file as a
// data: URL; from the PFX form it encrypts the raw PEM key, like here. The
// backend accepts both.
const encryptPrivateKey = async (privateKey: string, publicKeyPem: string) => {
    try {
        const aesKey = crypto.getRandomValues(new Uint8Array(32));
        const iv = crypto.getRandomValues(new Uint8Array(16));

        const aesCryptoKey = await crypto.subtle.importKey("raw", aesKey, "AES-CBC", false, ["encrypt"]);
        const encryptedData = await crypto.subtle.encrypt(
            { name: "AES-CBC", iv },
            aesCryptoKey,
            new TextEncoder().encode(privateKey),
        );

        const pemContents = publicKeyPem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace(/[\r\n]+/g, "");
        const binaryDer = Uint8Array.from(atob(pemContents), (c) => c.charCodeAt(0));

        const publicKey = await crypto.subtle.importKey(
            "spki",
            binaryDer,
            { name: "RSA-OAEP", hash: "SHA-256" },
            false,
            ["encrypt"],
        );
        const encryptedAesKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, aesKey);

        return {
            encryptedData: encodeBase64(iv) + encodeBase64(new Uint8Array(encryptedData)),
            encryptedKey: encodeBase64(new Uint8Array(encryptedAesKey)),
        };
    } catch (error) {
        console.error(error);
        return { encryptedData: "", encryptedKey: "" };
    }
};

// Creates a BYOC certificate object. `domain` is mandatory in the input but
// does NOT link the certificate: the portal always calls linkSaasCertificate
// afterwards. Returns the certificateId.
async function createSaasCertificate(
    profileId: string,
    region: string,
    domain: string,
    encryptedFieldValue: string,
    encryptedKey: string,
    cert: LoadedCert,
): Promise<string | null> {
    const data = await gql(
        "createSaasCertificate",
        "mutation createSaasCertificate($certificateInput: CreateCertificateInput!) {\n  createSaasCertificate(certificateInput: $certificateInput) {\n    certificateId\n    __typename\n  }\n}\n",
        {
            certificateInput: {
                certificateType: "BYOC",
                encryptedFieldValue,
                encryptedKey,
                certificate: cert.fullchain,
                certificateFile: `data:application/octet-stream;base64,${encodeBase64(new TextEncoder().encode(cert.fullchain))}`,
                certFileName: cert.certFileName,
                keyFileName: cert.keyFileName,
                sensitiveFieldName: "nexusCertificate",
                profileId,
                regions: [region],
                domain,
            },
        },
    );
    return data?.createSaasCertificate?.certificateId ?? null;
}

// Links an existing certificate to a domain. Same call for a freshly
// uploaded cert and for reusing one already on the platform.
async function linkSaasCertificate(domain: string, certificateId: string): Promise<boolean> {
    const data = await gql(
        "linkSaasCertificate",
        "mutation linkSaasCertificate($domain: String!, $certificateId: ID!) {\n  linkSaasCertificate(domain: $domain, certificateId: $certificateId)\n}\n",
        { domain, certificateId },
    );
    return data?.linkSaasCertificate === true;
}

// BYOC certificates that can be used for `domain` (the backend matches it
// against each cert's SAN, wildcards included). This is what the portal's
// "use an existing certificate" dropdown lists.
async function listSaasCertificates(domain: string, region: string): Promise<any[]> {
    const data = await gql(
        "listSaasCertificates",
        "query listSaasCertificates($filters: CertificateFilter, $paging: Paging) {\n  listSaasCertificates(filters: $filters, paging: $paging) {\n    certificateId\n    domains\n    certificateType\n    isWildcard\n    nickname\n    SAN\n    certificateFileName\n    certificateFile {\n      id\n      name\n    }\n    createdAt\n    updatedAt\n    certificates {\n      region\n      status\n      expirationDate\n    }\n  }\n}\n",
        { filters: { certificateType: "BYOC", domain, region }, paging: { offset: 0, limit: 50 } },
    );
    return data?.listSaasCertificates ?? [];
}

// Certificate file stored on the platform (data: URL with the fullchain PEM).
async function getFilePem(fileId: string): Promise<string | null> {
    const data = await gql(
        "file",
        "query file($getFileId: ID!) {\n  getFile(id: $getFileId) {\n    name\n    data\n    createDate\n  }\n}\n",
        { getFileId: fileId },
    );
    const dataUrl: string | undefined = data?.getFile?.data;
    if (!dataUrl) return null;
    const b64 = dataUrl.includes(",") ? dataUrl.split(",", 2)[1] : dataUrl;
    try {
        return new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
    } catch {
        return null;
    }
}

// Looks for a certificate already on the platform whose leaf is identical to
// `leaf`, among those usable for `domain`. Returns its certificateId or null.
async function findUploadedCertificate(domain: string, leaf: string): Promise<string | null> {
    const candidates = await listSaasCertificates(domain, REGION!);
    for (const c of candidates) {
        const fileId = c?.certificateFile?.id;
        if (!fileId) continue;
        const pem = await getFilePem(fileId);
        const first = pem ? pemCerts(pem)[0] : undefined;
        if (first && pemBody(first) === leaf) return c.certificateId;
    }
    return null;
}

// ----------------------------------------------------------------------------
// Operations
// ----------------------------------------------------------------------------

// Uploads every entry of `certificates:`. If the same leaf certificate is
// already on the platform it is not uploaded again (idempotent re-runs).
// Returns name → certificateId for the entries that are available, plus
// whether anything was created.
async function uploadCertificates(entries: CertificateEntry[]) {
    const ids = new Map<string, string>();
    let changed = false;

    for (const entry of entries) {
        console.log(`--------- upload "${entry.name}" started ---------`);
        let cert: LoadedCert;
        try {
            cert = await loadCertificate(entry);
        } catch (error) {
            await log(`UPLOAD FAILED ${entry.name}: ${(error as Error).message}`);
            continue;
        }
        for (const w of cert.warnings) await log(`WARNING ${entry.name}: ${w}`);
        if (!certCovers(cert.info.names, entry.domain)) {
            await log(`UPLOAD FAILED ${entry.name}: domain ${entry.domain} is not covered by the certificate (${cert.info.names.join(", ")})`);
            continue;
        }

        const existing = await findUploadedCertificate(entry.domain, cert.leaf);
        if (existing) {
            ids.set(entry.name, existing);
            await log(`UPLOAD SKIPPED ${entry.name}: already on the platform as ${existing}`);
            continue;
        }

        const publicKey = await getEncryptionPublicKey(PROFILE_PID!, REGION!);
        if (!publicKey) {
            await log(`UPLOAD FAILED ${entry.name}: no public key`);
            continue;
        }
        const encrypted = await encryptPrivateKey(cert.key, publicKey);
        if (!encrypted.encryptedData || !encrypted.encryptedKey) {
            await log(`UPLOAD FAILED ${entry.name}: encryption error`);
            continue;
        }

        const certificateId = await createSaasCertificate(
            PROFILE_PID!,
            REGION!,
            entry.domain,
            encrypted.encryptedData,
            encrypted.encryptedKey,
            cert,
        );
        if (!certificateId) {
            await log(`UPLOAD FAILED ${entry.name}: createSaasCertificate`);
            continue;
        }
        ids.set(entry.name, certificateId);
        changed = true;
        await log(`UPLOAD OK ${entry.name} → certificateId ${certificateId}`);
    }
    return { ids, changed };
}

// Resolves the certificateId of an `apply:` entry:
//   - certificate_id → used as is.
//   - certificate    → id from this run's upload, or else search the platform
//                      for the leaf of that `certificates:` entry among the
//                      certs usable for the target domain.
async function resolveCertificateId(
    item: ApplyEntry,
    byName: Map<string, CertificateEntry>,
    uploaded: Map<string, string>,
): Promise<string | null> {
    if (item.certificate_id) return item.certificate_id;
    if (!item.certificate) throw new Error("entry has neither certificate nor certificate_id");

    const entry = byName.get(item.certificate);
    if (!entry) throw new Error(`certificate "${item.certificate}" is not defined in certificates:`);
    const cert = await loadCertificate(entry);
    if (!certCovers(cert.info.names, item.domain)) {
        throw new Error(`certificate "${item.certificate}" does not cover ${item.domain} (${cert.info.names.join(", ")})`);
    }
    // Uploaded in this run (cached id) or already on the platform.
    if (uploaded.has(item.certificate)) return uploaded.get(item.certificate)!;
    const id = await findUploadedCertificate(item.domain, cert.leaf);
    if (id) uploaded.set(item.certificate, id); // cache for the next domains
    return id;
}

// Links certificates to domains according to `apply:`.
async function applyCertificates(
    items: ApplyEntry[],
    byName: Map<string, CertificateEntry>,
    uploaded: Map<string, string>,
) {
    let changed = false;
    for (const item of items) {
        const label = item.certificate ?? item.certificate_id ?? "?";
        console.log(`--------- apply ${label} → ${item.domain} started ---------`);
        let certificateId: string | null = null;
        try {
            certificateId = await resolveCertificateId(item, byName, uploaded);
        } catch (error) {
            await log(`APPLY FAILED ${item.domain}: ${(error as Error).message}`);
            continue;
        }
        if (!certificateId) {
            await log(`APPLY FAILED ${item.domain}: certificate "${label}" not found on the platform for this domain (not uploaded, or its SAN does not cover the domain)`);
            continue;
        }
        // Already linked → nothing to do (keeps re-runs from triggering a
        // needless publish + enforce).
        const current = await listSaasCertificates(item.domain, REGION!);
        if (current.some((c) => c.certificateId === certificateId && (c.domains ?? []).includes(item.domain.toLowerCase()))) {
            await log(`APPLY SKIPPED ${item.domain}: already linked to ${label} (${certificateId})`);
            continue;
        }
        if (await linkSaasCertificate(item.domain, certificateId)) {
            changed = true;
            await log(`APPLY OK ${item.domain} ← ${label} (${certificateId})`);
        } else {
            await log(`APPLY FAILED ${item.domain}: linkSaasCertificate (${certificateId})`);
        }
    }
    return changed;
}

// Converts the legacy `urls:` format (one cert per domain, upload + link)
// to `certificates:` + `apply:`. Entries sharing the same PEM files become a
// single upload that is linked to every domain.
function fromLegacyUrls(urls: any[]) {
    const certificates: CertificateEntry[] = [];
    const apply: ApplyEntry[] = [];
    const seen = new Map<string, string>();
    for (const u of urls) {
        const key = `${u.cert_pem}|${u.cert_key}`;
        let name = seen.get(key);
        if (!name) {
            name = basename(u.cert_pem);
            seen.set(key, name);
            certificates.push({ name, domain: u.domain, cert_pem: u.cert_pem, cert_key: u.cert_key });
        }
        apply.push({ domain: u.domain, certificate: name });
    }
    return { certificates, apply };
}

// ----------------------------------------------------------------------------
// Main
// ----------------------------------------------------------------------------

async function main() {
    const args = Deno.args;
    const mode = args.find((a) => !a.startsWith("--")) ?? "all";
    const noEnforce = args.includes("--no-enforce");
    if (!["upload", "apply", "all"].includes(mode)) {
        console.error(`Unknown mode "${mode}". Usage: upload-certificate-checkpoint-wafsaas.ts [upload|apply|all] [--no-enforce]`);
        Deno.exit(2);
    }

    const now = new Date();
    const p = (n: number) => String(n).padStart(2, "0");
    FILEPATH = `./${now.getFullYear()}-${p(now.getMonth() + 1)}-${p(now.getDate())}-${p(now.getHours())}-${p(now.getMinutes())}_upload-certificates_output.log`;

    // 1. Configuration.
    const config: any = await loadConfig("certificates.yaml");
    if (!config) return;
    PROFILE = config.configuration?.profile;
    REGION = config.configuration?.region;
    console.log("Profile and Region loaded:", PROFILE, REGION, "| mode:", mode, noEnforce ? "| --no-enforce" : "");

    let certificates: CertificateEntry[] = config.certificates ?? [];
    let apply: ApplyEntry[] = config.apply ?? [];
    if (config.urls?.length) {
        console.warn("certificates.yaml uses the legacy `urls:` format — converting to certificates: + apply:");
        const legacy = fromLegacyUrls(config.urls);
        certificates = [...certificates, ...legacy.certificates];
        apply = [...apply, ...legacy.apply];
    }
    const byName = new Map(certificates.map((c) => [c.name, c]));

    // 2. Login + profile.
    wafSession = await wafLogin(Deno.env.get("WAFAUTHURL")!, Deno.env.get("WAFKEY")!, Deno.env.get("WAFSECRET")!);
    if (!wafSession) return;
    PROFILE_PID = await wafProfiles();
    if (!PROFILE_PID) return;

    // 3. Upload and/or apply. Nothing is published per item.
    let changed = false;
    let uploaded = new Map<string, string>();
    if (mode === "upload" || mode === "all") {
        const r = await uploadCertificates(certificates);
        uploaded = r.ids;
        if (r.changed) changed = true;
    }
    if (mode === "apply" || mode === "all") {
        // Not `changed ||= await ...`: that short-circuits and skips apply.
        if (await applyCertificates(apply, byName, uploaded)) changed = true;
    }

    // 4. A single publish + enforce at the end.
    if (!changed) {
        await log("No changes in this run — skipping publish/enforce.");
        return;
    }
    if (noEnforce) {
        await log("--no-enforce: changes left pending. Run enforce-checkpoint-wafsaas.ts when done.");
        return;
    }
    const ok = await publishAndEnforce();
    if (!ok) {
        console.error("Publish/enforce failed. Discarding changes...");
        await discardChanges();
    }
}

if (import.meta.main) {
    main()
        .then(() => console.log("done"))
        .catch((error) => console.error("Error:", error));
}

// Exported for offline tests only.
export { certCovers, fromLegacyUrls, loadCertificate, pemBody, pemCerts };
