// ============================================================================
// apply-certificates-checkpoint-wafsaas.ts
// ----------------------------------------------------------------------------
// Links certificates that are already on the platform to asset domains in
// Check Point CloudGuard WAF SaaS / Infinity Next, from apply.yaml.
//
// Usage:
//   dotenvx run -- deno run -A apply-certificates-checkpoint-wafsaas.ts [--dry-run] [--no-enforce]
//
// Certificates are referenced by their NAME IN THE PORTAL (unique on the
// platform) or by certificate_id. It works for certificates uploaded with
// upload-certificates-checkpoint-wafsaas.ts and for those uploaded by hand
// in the portal. No certificate files or private keys are needed.
//
// Before any change, a plan is printed: LINK / SKIP (already linked) /
// ERROR. Every check is local against the platform's data (certificate
// exists, is BYOC, its SAN covers the domain, not expired, the domain belongs
// to an asset) so linkSaasCertificate is never called blind — an unknown
// certificateId makes the backend unlink the domain in the draft.
//
// Linking a domain to a different certificate replaces the previous one; the
// old certificate stays on the platform, unlinked. Publish + enforce runs once
// at the end, only if something was linked; --no-enforce leaves it pending.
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
import { type ApplyAction, linkSaasCertificate, listAllCertificates, planApply } from "./lib/certs.ts";

const USAGE = "Usage: apply-certificates-checkpoint-wafsaas.ts [--dry-run] [--no-enforce]";

function describe(a: ApplyAction): string {
    switch (a.kind) {
        case "link": {
            const old = a.replaces.length ? ` (replaces "${a.replaces.map((c) => c.certificateFileName).join(", ")}")` : "";
            return `LINK   ${a.domain} ← "${a.cert.certificateFileName}" (${a.cert.certificateId})${old}`;
        }
        case "skip":
            return `SKIP   ${a.domain} ← "${a.cert.certificateFileName}": already linked`;
        case "error":
            return `ERROR  ${a.domain} ← ${a.label}: ${a.reason}`;
    }
}

async function main(): Promise<number> {
    const args = Deno.args;
    const unknown = args.filter((a) => !["--dry-run", "--no-enforce"].includes(a));
    if (unknown.length) {
        console.error(`Unknown argument(s): ${unknown.join(" ")}\n${USAGE}`);
        return 2;
    }
    const dryRun = args.includes("--dry-run");
    const noEnforce = args.includes("--no-enforce");
    const log = new Logger(dryRun ? null : runLogPath("apply-certificates"));

    // 1. Configuration — before touching the API.
    const config = await loadYamlFile("apply.yaml");
    const { profile: profileName, region: yamlRegion } = readProfileConfig(config, "apply.yaml");
    if (!Array.isArray(config.apply) || config.apply.length === 0) throw new ConfigError("apply.yaml: `apply:` must be a non-empty list");

    // 2. Tenant state + plan.
    const client = new WafClient({ ...credentialsFromEnv(), logger: log });
    const profile = await client.resolveProfile(profileName, yamlRegion);
    const platform = await listAllCertificates(client, profile.region);
    const assetDomains = new Set<string>();
    for (const a of await client.listWebAssets()) {
        for (const u of a.urls) {
            try { assetDomains.add(new URL(u).hostname.toLowerCase()); } catch { /* not a URL */ }
        }
    }
    const plan = planApply(config.apply, platform, assetDomains);

    log.info(`Plan (${dryRun ? "dry run" : "execute"}):`);
    for (const a of plan) log.info(`  ${describe(a)}`); // the label already says LINK / SKIP / ERROR
    const failures: string[] = plan.filter((a) => a.kind === "error").map((a) => `${a.domain}: ${(a as { reason: string }).reason}`);
    const toLink = plan.filter((a): a is Extract<ApplyAction, { kind: "link" }> => a.kind === "link");
    if (dryRun) {
        log.info(`Dry run: ${toLink.length} to link, ${plan.filter((a) => a.kind === "skip").length} already linked, ${failures.length} problem(s). Nothing changed.`);
        return failures.length ? 1 : 0;
    }

    const before = await client.pendingState();
    if (before.draftChanges > 0) {
        log.warn(`The tenant already has ${before.draftChanges} unpublished change(s) not made by this run (e.g. a previous upload --no-enforce) — they will be published too, and will not be discarded if the publish fails.`);
    }

    // 3. Link. A failure does not stop the batch.
    let changed = false;
    for (const a of toLink) {
        try {
            const ok = await client.guardedMutation(`linkSaasCertificate ${a.domain}`, () => linkSaasCertificate(client, a.domain, a.cert.certificateId));
            if (!ok) throw new Error("linkSaasCertificate returned false");
            changed = true;
            log.info(`LINKED ${a.domain} ← "${a.cert.certificateFileName}"`);
        } catch (e) {
            failures.push(`${a.domain}: ${(e as Error).message}`);
            log.error(`FAILED ${a.domain}: ${(e as Error).message}`);
        }
    }

    // 4. A single publish + enforce at the end. Pending changes from an
    // earlier `upload --no-enforce` are published here too.
    failures.push(...await finishRun(client, {
        changed: changed || before.draftChanges > 0,
        noEnforce,
        draftBefore: before.draftChanges,
        enforceHint: "Apply them with enforce-checkpoint-wafsaas.ts.",
    }));
    log.info(`Summary: ${toLink.length} to link, ${plan.filter((a) => a.kind === "skip").length} already linked, ${failures.length} problem(s).`);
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
