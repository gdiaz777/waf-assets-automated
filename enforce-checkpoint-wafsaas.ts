// ============================================================================
// enforce-checkpoint-wafsaas.ts
// ----------------------------------------------------------------------------
// Standalone helper: applies whatever is pending in the tenant.
//   - draft changes (not published)   → publish, wait for the PublishPolicy
//                                       task, then enforce
//   - published but not enforced      → enforce
//   - nothing pending                 → nothing (unless --force)
//
// Use it after running the other scripts with --no-enforce, or when the
// portal shows "Certificate issued. Enforce policy to proceed." — that state
// does not always show up as pending, hence --force.
//
// Usage:
//   dotenvx run -- deno run -A enforce-checkpoint-wafsaas.ts [--force] [--status]
//     --status   only print what is pending, change nothing
//     --force    enforce even if nothing looks pending
//
// Exit code: 0 OK / nothing to do, 1 publish or enforce failed, 2 bad usage
// or configuration.
// ============================================================================

import { ConfigError, credentialsFromEnv, Logger, runLogPath, WafClient } from "./lib/waf-api.ts";

async function main(): Promise<number> {
    const args = Deno.args;
    const unknown = args.filter((a) => !["--force", "--status"].includes(a));
    if (unknown.length) {
        console.error(`Unknown argument(s): ${unknown.join(" ")}\nUsage: enforce-checkpoint-wafsaas.ts [--force] [--status]`);
        return 2;
    }
    const force = args.includes("--force");
    const statusOnly = args.includes("--status");

    const log = new Logger(statusOnly ? null : runLogPath("enforce"));
    const client = new WafClient({ ...credentialsFromEnv(), logger: log });

    if (statusOnly) {
        const s = await client.pendingState();
        log.info(`Draft changes (not published): ${s.draftChanges}`);
        log.info(`Published, not enforced:       ${s.unenforcedSessions}`);
        return 0;
    }

    const result = await client.publishAndEnforce({ force });
    if (!result.ok) {
        log.error(`Publish/enforce failed: ${result.reason}`);
        return 1;
    }
    log.info(result.enforced ? "Done: policy enforced." : `Done: ${result.reason}.`);
    return 0;
}

if (import.meta.main) {
    main()
        .then((code) => Deno.exit(code))
        .catch((error) => {
            console.error(error instanceof ConfigError ? `Configuration error: ${error.message}` : `Error: ${error?.message ?? error}`);
            Deno.exit(error instanceof ConfigError ? 2 : 1);
        });
}
