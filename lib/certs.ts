// ============================================================================
// lib/certs.ts
// ----------------------------------------------------------------------------
// Certificate code shared by upload-certificates-… and apply-certificates-…:
//
//   - Local material: load PEM/PFX, validate and normalise (openssl CLI).
//   - Hybrid AES-CBC + RSA-OAEP encryption of the private key.
//   - Certificate API calls (createSaasCertificate, linkSaasCertificate,
//     listSaasCertificates, getFile, getPublicKey).
//   - planApply(): pure function that turns apply.yaml entries + the
//     certificates on the platform into link / skip / error actions.
//
// A certificate's NAME on the platform (certificateFileName, the name shown
// in the portal) is unique: the backend refuses a second certificate with an
// existing name. Upload sets it from the YAML `name`; apply looks it up.
// ============================================================================

import { encode as encodeBase64 } from "https://deno.land/std@0.208.0/encoding/base64.ts";
import { WafClient } from "./waf-api.ts";

// ----------------------------------------------------------------------------
// Types
// ----------------------------------------------------------------------------

// Entry of `certificates:` in certificates.yaml.
export interface CertificateEntry {
    name: string;              // Name shown in the portal. Unique on the platform.
    domain: string;            // Existing asset domain covered by the cert (required by createSaasCertificate).
    cert_pem?: string;         // PEM: fullchain (leaf + intermediates).
    cert_key?: string;         // PEM: private key without passphrase.
    cert_pfx?: string;         // PFX/P12 alternative to cert_pem + cert_key.
    pfx_password_env?: string; // Env var holding the PFX password (keeps it out of the YAML).
}

// Certificate material loaded from disk, normalised to PEM.
export interface LoadedCert {
    fullchain: string;    // Leaf + intermediates, PEM.
    leaf: string;         // Leaf only, normalised (used to find it on the platform).
    key: string;          // Private key, PEM.
    certFileName: string; // Name shown in the portal (= entry.name).
    keyFileName: string;
    info: CertInfo;       // Parsed leaf.
    warnings: string[];   // Non-blocking findings of the local validation.
}

// Parsed leaf certificate.
export interface CertInfo {
    subject: string;
    issuer: string;
    notBefore: Date;
    notAfter: Date;
    names: string[];      // SAN DNS names (CN if there is no SAN), lower case.
}

// A certificate as returned by listSaasCertificates.
export interface PlatformCert {
    certificateId: string;
    certificateType: string;          // "BYOC" | "CPManaged"
    certificateFileName?: string | null; // Name shown in the portal.
    domains?: string[];               // Domains it is linked to.
    SAN?: string[];
    certificateFile?: { id: string; name?: string } | null;
    certificates?: { region: string; status: string; expirationDate?: string | null }[];
}

// ----------------------------------------------------------------------------
// Certificate material
// ----------------------------------------------------------------------------

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const PEM_KEY_RE = /-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/;

export function pemCerts(text: string): string[] {
    return text.match(PEM_CERT_RE) ?? [];
}

// Base64 body of a PEM block without headers or whitespace — stable key to
// compare a local cert with the copy stored on the platform.
export function pemBody(pem: string): string {
    return pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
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
export function certCovers(names: string[], domain: string): boolean {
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
// The certificate is shown in the portal under `entry.name` (sent as
// certFileName/keyFileName), so the YAML name is also the display name.
export async function loadCertificate(entry: CertificateEntry): Promise<LoadedCert> {
    const name = String(entry.name ?? "").trim();
    if (!name) throw new Error("certificate entry without `name` (it is the name shown in the portal)");
    if (entry.cert_pfx) {
        const password = entry.pfx_password_env ? Deno.env.get(entry.pfx_password_env) ?? "" : "";
        if (entry.pfx_password_env && !password) {
            throw new Error(`env var ${entry.pfx_password_env} (PFX password) is not set`);
        }
        const { leaf, chain, key } = await readPfx(entry.cert_pfx, password);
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
        certFileName: name,
        keyFileName: name,
    };
}

// ----------------------------------------------------------------------------
// Encryption + certificate API
// ----------------------------------------------------------------------------

// RSA public key used to encrypt the local AES key. sensitiveFieldName
// "nexusCertificate" identifies the kind of secret being uploaded.
export async function getEncryptionPublicKey(client: WafClient, profileId: string, region: string): Promise<string | null> {
    const data = await client.tryGql(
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
export const encryptPrivateKey = async (privateKey: string, publicKeyPem: string) => {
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

// Turns the backend messages seen in tests into actionable ones.
export function explainCreateError(name: string, message: string): string {
    if (/already exist/i.test(message)) {
        return `the name "${name}" is already used by another certificate on the platform. ` +
            `Certificate names must be unique: when renewing, give the new certificate a new name ` +
            `(e.g. "${name}-2027") and point apply.yaml to it. (${message})`;
    }
    if (/already assigned/i.test(message)) {
        return `this exact certificate is already on the platform (${message})`;
    }
    return message;
}

// Creates a BYOC certificate object. `domain` is mandatory in the input but
// does NOT link the certificate: the portal always calls linkSaasCertificate
// afterwards. Returns the certificateId.
// Throws WafApiError with the backend message on failure.
export async function createSaasCertificate(
    client: WafClient,
    profileId: string,
    region: string,
    domain: string,
    encryptedFieldValue: string,
    encryptedKey: string,
    cert: LoadedCert,
): Promise<string | null> {
    const data = await client.gql(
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
// Throws WafApiError with the backend message on failure.
export async function linkSaasCertificate(client: WafClient, domain: string, certificateId: string): Promise<boolean> {
    const data = await client.gql(
        "linkSaasCertificate",
        "mutation linkSaasCertificate($domain: String!, $certificateId: ID!) {\n  linkSaasCertificate(domain: $domain, certificateId: $certificateId)\n}\n",
        { domain, certificateId },
    );
    return data?.linkSaasCertificate === true;
}

// BYOC certificates that can be used for `domain` (the backend matches it
// against each cert's SAN, wildcards included). This is what the portal's
// "use an existing certificate" dropdown lists.
export async function listSaasCertificates(client: WafClient, domain: string, region: string): Promise<PlatformCert[]> {
    const data = await client.gql(
        "listSaasCertificates",
        "query listSaasCertificates($filters: CertificateFilter, $paging: Paging) {\n  listSaasCertificates(filters: $filters, paging: $paging) {\n    certificateId\n    domains\n    certificateType\n    isWildcard\n    nickname\n    SAN\n    certificateFileName\n    certificateFile {\n      id\n      name\n    }\n    createdAt\n    updatedAt\n    certificates {\n      region\n      status\n      expirationDate\n    }\n  }\n}\n",
        { filters: { certificateType: "BYOC", domain, region }, paging: { offset: 0, limit: 50 } },
    );
    return data?.listSaasCertificates ?? [];
}

// Certificate file stored on the platform (data: URL with the fullchain PEM).
async function getFilePem(client: WafClient, fileId: string): Promise<string | null> {
    const data = await client.tryGql(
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
export async function findUploadedCertificate(client: WafClient, region: string, domain: string, leaf: string): Promise<string | null> {
    const candidates = await listSaasCertificates(client, domain, region);
    for (const c of candidates) {
        const fileId = c?.certificateFile?.id;
        if (!fileId) continue;
        const pem = await getFilePem(client, fileId);
        const first = pem ? pemCerts(pem)[0] : undefined;
        if (first && pemBody(first) === leaf) return c.certificateId;
    }
    return null;
}

// Every certificate (BYOC and CPManaged) of the region, paginated.
export async function listAllCertificates(client: WafClient, region: string): Promise<PlatformCert[]> {
    const pageSize = 100;
    const all: PlatformCert[] = [];
    for (let offset = 0; ; offset += pageSize) {
        const data = await client.gql(
            "listSaasCertificates",
            "query listSaasCertificates($filters: CertificateFilter, $paging: Paging) {\n  listSaasCertificates(filters: $filters, paging: $paging) {\n    certificateId\n    certificateType\n    certificateFileName\n    domains\n    SAN\n    certificates {\n      region\n      status\n      expirationDate\n    }\n  }\n}\n",
            { filters: { region }, paging: { offset, limit: pageSize } },
        );
        const page: PlatformCert[] = data?.listSaasCertificates ?? [];
        all.push(...page);
        if (page.length < pageSize) return all;
    }
}

// ----------------------------------------------------------------------------
// apply.yaml
// ----------------------------------------------------------------------------

// Entry of `apply:` in apply.yaml.
export interface ApplyEntry {
    domain: string;            // Asset domain (hostname) to link.
    certificate?: string;      // Certificate name as shown in the portal.
    certificate_id?: string;   // Or its certificateId.
}

export type ApplyAction =
    | { kind: "link"; domain: string; label: string; cert: PlatformCert; replaces: PlatformCert[] }
    | { kind: "skip"; domain: string; label: string; cert: PlatformCert }
    | { kind: "error"; domain: string; label: string; reason: string };

const HOSTNAME_RE = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

function certLabel(c: PlatformCert): string {
    return c.certificateFileName ? `"${c.certificateFileName}" (${c.certificateId})` : `(no name) ${c.certificateId}`;
}

// Pure: decides what to do with each apply.yaml entry, given the certificates
// on the platform and (optionally) the domains of the tenant's assets.
//   link  → linkSaasCertificate(domain, cert)
//   skip  → already linked to that certificate
//   error → reported, nothing sent (an unknown certificateId in a link would
//           unlink the domain in the draft — never sent blind)
export function planApply(
    raw: unknown,
    platform: PlatformCert[],
    assetDomains: Set<string> | null,
    now = new Date(),
): ApplyAction[] {
    if (!Array.isArray(raw)) return [{ kind: "error", domain: "-", label: "-", reason: "apply: must be a list" }];
    const seen = new Set<string>();
    return raw.map((e: any, i): ApplyAction => {
        const domain = String(e?.domain ?? "").trim().toLowerCase().replace(/\.$/, "");
        const label = String(e?.certificate ?? e?.certificate_id ?? "?");
        const err = (reason: string): ApplyAction => ({ kind: "error", domain: domain || `apply[${i}]`, label, reason });

        if (!domain) return err("domain is required");
        if (/[/:]/.test(domain)) return err(`domain must be a hostname, not a URL ("${e.domain}")`);
        if (!HOSTNAME_RE.test(domain)) return err(`"${e.domain}" is not a valid hostname`);
        if (seen.has(domain)) return err("domain listed more than once in apply:");
        seen.add(domain);
        const hasName = e?.certificate !== undefined && e?.certificate !== null && String(e.certificate).trim() !== "";
        const hasId = e?.certificate_id !== undefined && e?.certificate_id !== null && String(e.certificate_id).trim() !== "";
        if (hasName === hasId) return err("set exactly one of certificate (portal name) or certificate_id");
        if (assetDomains && !assetDomains.has(domain)) return err(`${domain} is not a domain of any asset in the tenant`);

        let cert: PlatformCert | undefined;
        if (hasName) {
            const name = String(e.certificate).trim();
            const matches = platform.filter((c) => c.certificateFileName === name);
            if (matches.length === 0) {
                const ci = platform.find((c) => (c.certificateFileName ?? "").toLowerCase() === name.toLowerCase());
                return err(`no certificate named "${name}" on the platform${ci ? ` (did you mean "${ci.certificateFileName}"? names are case-sensitive)` : ""}`);
            }
            if (matches.length > 1) {
                return err(`${matches.length} certificates are named "${name}" — use certificate_id (${matches.map((c) => c.certificateId).join(", ")})`);
            }
            cert = matches[0];
        } else {
            const id = String(e.certificate_id).trim();
            cert = platform.find((c) => c.certificateId === id);
            if (!cert) return err(`no certificate with id ${id} on the platform`);
        }

        if (cert.certificateType !== "BYOC") return err(`${certLabel(cert)} is a ${cert.certificateType} certificate — only uploaded (BYOC) certificates can be applied`);
        const san = (cert.SAN ?? []).map((n) => n.toLowerCase());
        if (!certCovers(san, domain)) return err(`${certLabel(cert)} does not cover ${domain} (SAN: ${san.join(", ") || "none"})`);
        const expiry = (cert.certificates ?? []).map((r) => r.expirationDate).filter((d): d is string => !!d).map((d) => new Date(d.endsWith("Z") ? d : `${d}Z`));
        if (expiry.length && Math.min(...expiry.map((d) => d.getTime())) <= now.getTime()) {
            return err(`${certLabel(cert)} expired on ${expiry[0].toISOString().slice(0, 10)}`);
        }
        const notIssued = (cert.certificates ?? []).filter((r) => r.status !== "ISSUED");
        if (notIssued.length) return err(`${certLabel(cert)} is not ISSUED (${notIssued.map((r) => `${r.region}: ${r.status}`).join(", ")})`);

        if ((cert.domains ?? []).map((d) => d.toLowerCase()).includes(domain)) return { kind: "skip", domain, label, cert };
        const replaces = platform.filter((c) => c !== cert && (c.domains ?? []).map((d) => d.toLowerCase()).includes(domain));
        return { kind: "link", domain, label, cert, replaces };
    });
}
