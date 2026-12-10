// ============================================================================
// upload-certificates-checkpoint-wafsaas.ts
// ----------------------------------------------------------------------------
// Uploads BYOC SSL/TLS certificates to Check Point CloudGuard WAF SaaS /
// Infinity Next from certificates.yaml (PEM or PFX). It does NOT link them
// to any asset: that is apply-certificates-checkpoint-wafsaas.ts.
//
// Usage:
//   dotenvx run -- deno run -A upload-certificates-checkpoint-wafsaas.ts [--no-enforce]
//
// Each certificate is created under its YAML `name`, which is the name shown
// in the portal and the one apply.yaml refers to. Names are UNIQUE on the
// platform: a renewed certificate needs a new name.
//
// Re-runs are idempotent: a certificate whose leaf is already on the
// platform is not uploaded again. Publish + enforce runs once at the end,
// only if something was uploaded; --no-enforce leaves it pending (e.g. to
// apply right after and enforce once).
//
// Flow verified against portal HAR captures (Dec 2026), PEM and PFX:
//   getPublicKey → createSaasCertificate → asyncPublishChanges → getTask(publish)
//   until Succeeded → enforcePolicy. For PFX the portal converts to PEM in the
//   browser; the API payload is the same. This script uses the openssl CLI.
//
// Security model: the private key NEVER travels in clear. It is encrypted
// locally with AES-CBC; the AES key is encrypted with the RSA-OAEP public
// key the backend hands out (hybrid encryption).
// ============================================================================

import {
    ConfigError,
    credentialsFromEnv,
    finishRun,
    loadYamlFile,
    Logger,
    readProfileConfig,
    runLogPath,
    WafClient,
} from "./lib/waf-api.ts";
import {
    type CertificateEntry,
    certCovers,
    createSaasCertificate,
    encryptPrivateKey,
    explainCreateError,
    findUploadedCertificate,
    getEncryptionPublicKey,
    type LoadedCert,
    loadCertificate,
} from "./lib/certs.ts";

const USAGE = "Usage: upload-certificates-checkpoint-wafsaas.ts [--no-enforce]";

// Validates the `certificates:` list. Configuration problems (not a list,
// duplicate names, an `apply:` section left from the old single-script
// format) stop the run before any API call.
export function validateCertificatesConfig(config: any): CertificateEntry[] {
    if (config?.apply !== undefined || config?.urls !== undefined) {
        throw new ConfigError("certificates.yaml must only contain configuration: and certificates:. Move the `apply:` entries to apply.yaml (certificate = the certificate's name in the portal); the legacy `urls:` format is no longer supported");
    }
    const list = config?.certificates;
    if (!Array.isArray(list) || list.length === 0) throw new ConfigError("certificates.yaml: `certificates:` must be a non-empty list");
    const names = list.map((c: any) => String(c?.name ?? "").trim());
    const dup = names.find((n: string, i: number) => n && names.indexOf(n) !== i);
    if (dup) throw new ConfigError(`duplicate certificate name "${dup}" in certificates: (names are unique on the platform)`);
    return list;
}

async function main(): Promise<number> {
    const args = Deno.args;
    const unknown = args.filter((a) => a !== "--no-enforce");
    if (unknown.length) {
        console.error(`Unknown argument(s): ${unknown.join(" ")}\n${USAGE}`);
        return 2;
    }
    const noEnforce = args.includes("--no-enforce");
    const log = new Logger(runLogPath("upload-certificates"));

    // 1. Configuration — before touching the API.
    const config = await loadYamlFile("certificates.yaml");
    const { profile: profileName, region: yamlRegion } = readProfileConfig(config, "certificates.yaml");
    const entries = validateCertificatesConfig(config);
    log.info(`${entries.length} certificate(s) to upload${noEnforce ? " (--no-enforce)" : ""}`);

    // 2. Login + profile (real region from the API).
    const client = new WafClient({ ...credentialsFromEnv(), logger: log });
    const profile = await client.resolveProfile(profileName, yamlRegion);
    const before = await client.pendingState();
    if (before.draftChanges > 0) {
        log.warn(`The tenant already has ${before.draftChanges} unpublished change(s) not made by this run — they will be published too, and will not be discarded if the publish fails.`);
    }

    // 3. Upload, one certificate at a time; a failure does not stop the batch.
    const failures: string[] = [];
    const fail = (name: string, msg: string) => {
        failures.push(`${name}: ${msg}`);
        log.error(`UPLOAD FAILED ${name}: ${msg}`);
    };
    let changed = false;
    for (const entry of entries) {
        const name = String(entry?.name ?? "").trim() || "(no name)";
        log.info(`--------- upload "${name}" ---------`);
        let cert: LoadedCert;
        try {
            if (!entry?.domain) throw new Error("`domain` is required (an existing asset domain covered by the certificate)");
            cert = await loadCertificate(entry);
        } catch (e) {
            fail(name, (e as Error).message);
            continue;
        }
        for (const w of cert.warnings) log.warn(`${name}: ${w}`);
        if (!certCovers(cert.info.names, entry.domain)) {
            fail(name, `domain ${entry.domain} is not covered by the certificate (${cert.info.names.join(", ")})`);
            continue;
        }

        try {
            const existing = await findUploadedCertificate(client, profile.region, entry.domain, cert.leaf);
            if (existing) {
                log.info(`UPLOAD SKIPPED ${name}: this certificate is already on the platform (${existing})`);
                continue;
            }
            const publicKey = await getEncryptionPublicKey(client, profile.id, profile.region);
            if (!publicKey) throw new Error("could not get the encryption public key");
            const encrypted = await encryptPrivateKey(cert.key, publicKey);
            if (!encrypted.encryptedData || !encrypted.encryptedKey) throw new Error("encryption error");
            const id = await client.guardedMutation(`createSaasCertificate ${name}`, () =>
                createSaasCertificate(client, profile.id, profile.region, entry.domain, encrypted.encryptedData, encrypted.encryptedKey, cert));
            if (!id) throw new Error("createSaasCertificate returned no certificateId");
            changed = true;
            log.info(`UPLOAD OK ${name} → ${id} (expires ${cert.info.notAfter.toISOString().slice(0, 10)}; SAN ${cert.info.names.join(", ")})`);
        } catch (e) {
            fail(name, explainCreateError(name, (e as Error).message));
        }
    }

    // 4. A single publish + enforce at the end.
    failures.push(...await finishRun(client, {
        changed,
        noEnforce,
        draftBefore: before.draftChanges,
        enforceHint: "Run apply-certificates-checkpoint-wafsaas.ts (it publishes everything) or enforce-checkpoint-wafsaas.ts.",
    }));
    log.info(`Summary: ${failures.length} problem(s).`);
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
