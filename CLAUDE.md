# waf-assets-automated/ — Claude context

Tooling that creates **Web Application assets**, uploads **BYOC certificates** and links them to assets in Check Point CloudGuard WAF SaaS / Infinity Next, plus a standalone publish+enforce helper.

For the workspace-wide context (stack, shared API patterns, hybrid cert encryption, etc.) see [../CLAUDE.md](../CLAUDE.md). User-facing docs are in [README.md](README.md).

---

## What is here

| File | Purpose |
|------|---------|
| `lib/waf-api.ts` | Shared API client used by every script: login/token renewal, timeouts, error handling, retries, task polling, `publishAndEnforce`, `guardedMutation`, `finishRun`, YAML/profile helpers, logger. **Put API plumbing here, not in the scripts.** |
| `deploy-assets-checkpoint-waf-saas.ts` | Validates `assets.yaml`, builds a plan against the tenant (CREATE / EXISTS / HOST / CONFLICT), creates assets (BYOC or CPManaged from `owncertificate`), adds/updates the Host header. `--dry-run`, `--no-enforce`. Single publish+enforce at end of batch. |
| `lib/certs.ts` | Certificate code shared by upload and apply: load/validate/normalise PEM/PFX (openssl CLI), hybrid encryption, certificate API calls, `listAllCertificates`, and the pure `planApply`. |
| `upload-certificates-checkpoint-wafsaas.ts` | Uploads BYOC certs from `certificates.yaml` (`createSaasCertificate`, PEM or PFX) under their YAML `name` (= portal name). Never links. `--no-enforce`. |
| `apply-certificates-checkpoint-wafsaas.ts` | Links certs already on the platform to asset domains from `apply.yaml`, by **portal name** or `certificate_id` — no files/keys needed. Plan LINK / SKIP / ERROR, `--dry-run`, `--no-enforce`. |
| `enforce-checkpoint-wafsaas.ts` | Standalone helper — publishes the draft if any, enforces if anything is pending. `--status` (read-only), `--force` (enforce even if nothing is reported pending, e.g. *"Certificate issued. Enforce policy to proceed."*). |
| `python/` | Python port (`waf-assets deploy|upload|apply|enforce`, package `waf_assets`): same YAML, behaviour and messages; certificates via `cryptography` (no openssl). Tests: `cd python && uv run pytest` (offline, `httpx.MockTransport`). **Keep both versions in step** when changing behaviour. |
| `tests/` | `deno test -A tests/` — offline (mock API + throwaway PKI). `TEST-PLAN.md` lists offline and live cases with results. |
| `assets.yaml` | Asset definitions. See below. |
| `certificates.yaml` | Certificates to upload. See below. |
| `apply.yaml` | Which certificate goes on which domain. See below. |
| `.env` | Secrets (`WAFAUTHURL` / `WAFKEY` / `WAFSECRET`). Gitignored. |
| `*.pem`, `*.key`, `*.crt`, `*.cer`, `*.pfx` | Certificate material. Gitignored. |
| `*_deploy-assets_output.log`, `*_upload-certificates_output.log`, `*_apply-certificates_output.log`, `*_enforce_output.log` | Per-run append-only logs. Gitignored. |

Exit codes (all scripts): `0` OK / nothing to do, `1` some item, conflict or publish/enforce failed, `2` config/usage error (nothing touched).

---

## Recommended execution order

```bash
# 1. Create assets (BYOC ones will have no cert yet)
dotenvx run -- deno run -A deploy-assets-checkpoint-waf-saas.ts

# 2. Upload certificates, then link them (one publish+enforce at the end)
dotenvx run -- deno run -A upload-certificates-checkpoint-wafsaas.ts --no-enforce
dotenvx run -- deno run -A apply-certificates-checkpoint-wafsaas.ts --dry-run
dotenvx run -- deno run -A apply-certificates-checkpoint-wafsaas.ts

# 3. Only if the portal still shows pending changes — usually not needed,
#    because steps 1 and 2 already publish+enforce at the end
dotenvx run -- deno run -A enforce-checkpoint-wafsaas.ts
```

If every asset is `owncertificate: false` (CPManaged), step 1 alone is sufficient.

---

## `assets.yaml` schema

```yaml
configuration:
  profile: "<profile_name>"        # AppSecSaaS profile name (script resolves UUID)
  region: "<region>"               # e.g. eu-west-1

assets:
  - name: "<asset_name>"           # unique asset name
    domain: "<url1, url2, ...>"    # comma-separated https://… URLs, or a YAML list
    owncertificate: <true|false>   # true → BYOC, false → CPManaged
    upstream: "<upstream_url>"     # backend the WAF forwards to
    host: "<optional_host_value>"  # optional Host header rewrite (added via
                                   # updateWebApplicationProxySetting)
```

When `host` is set, the script applies it after creation by sending two proxy items: `isSetHeader=true` and `setHeader=Host:<value>`. On an existing asset whose Host differs, the items are updated (plan line `HOST`). A failure on Host header does NOT undo the asset creation — both outcomes are logged separately.

---

## `certificates.yaml` schema (upload)

```yaml
configuration:
  profile: "<profile_name>"
  region: "<region>"

certificates:
  - name: "<certificate_name>"     # shown in the portal; must be UNIQUE on the platform
    domain: "<existing_asset_domain>"  # required by createSaasCertificate; does NOT link
    cert_pem: "<fullchain_pem>"        # PEM pair...
    cert_key: "<privkey_pem>"          # (NO passphrase)
    # cert_pfx: "<pfx>"                # ...or PFX
    # pfx_password_env: "<ENV_VAR>"
```

An `apply:` section or the legacy `urls:` list in this file is a ConfigError (exit 2) that says to move it to `apply.yaml`.

## `apply.yaml` schema (apply)

```yaml
configuration:
  profile: "<profile_name>"
  region: "<region>"

apply:
  - domain: "<asset_domain>"            # hostname, not a URL
    certificate: "<name_in_the_portal>" # = certificateFileName, case-sensitive
    # certificate_id: "<uuid>"          # alternative (exactly one of the two)
```

---

## Script-specific notes

### `deploy-assets-checkpoint-waf-saas.ts`

- **Validation before any API call** (`validateAssets`): invalid entries are skipped with an error, the rest go on. URLs normalised (lowercase host, no trailing `/`); duplicates of name/URL inside the YAML rejected; `owncertificate` must be a real boolean.
- **Plan** (`buildPlan`, pure + unit-tested): `CREATE`; `EXISTS` (by exact name — upstream/URL drift is only **warned**, never changed); `HOST` (Host header differs → update); `CONFLICT` (URL owned by another asset → not created). `--dry-run` prints the plan and stops.
- **Region**: the profile's real region from `ConfigProfiles` is used; a different `configuration.region` is warned and ignored.
- **`validateName(name, type: Asset)`** only returns false for a name already taken by another *asset* — practice/profile names are accepted. Mostly a race guard, since existing names are already `EXISTS`.
- **`newAssetByWizard` quirks**: the wizard body mirrors what the portal posts. Defaults applied:
  - `stage: "Staging"`, `state: "Active"`.
  - Source identification via `XForwardedFor` (override if the asset sits behind a different proxy).
  - Default practices: WebApplication (Learn + WebAttacks AccordingToPractice + IPS AccordingToPractice), APIProtection (all Disabled), AIGuard (Disabled).
- **Single publish/enforce** at the end, via `client.publishAndEnforce()` — publishes only if the draft has changes, enforces if anything is pending; nothing pending → no publish/enforce.
- **Pre-existing draft** (someone in the portal / previous failed run): warned; it gets published with ours and is never auto-discarded.
- **Rollback**: if publish fails and nothing was published and there was no pre-existing draft, `discardChanges`.

### Certificates (`lib/certs.ts`, `upload-certificates-…`, `apply-certificates-…`)

- **Flow verified against portal HARs (Dec 2026)**, PEM and PFX: `getPublicKey` → `createSaasCertificate` → `linkSaasCertificate` (domain A) → reuse: `linkSaasCertificate` (domain B) → `asyncPublishChanges` → `getTask` until `Succeeded` → `enforcePolicy`. Upload and apply are now separate scripts; `upload --no-enforce` + `apply` still gives a single publish+enforce (apply publishes any pending draft, with a warning).
- **Names**: the YAML `name` is sent as `certFileName` and `keyFileName`, so it is the name shown in the portal (`listSaasCertificates.certificateFileName`). The portal itself uses `<file>_DD-Mon-YYYY_HH:MM:SS`; we deliberately use the plain name. **Names are unique on the platform**: a different cert with an existing name → *"Custom object with name '…' already exist"* (mapped by `explainCreateError`). Renewal = new name + point `apply.yaml` to it (tested live: plan shows `replaces "<old>"`, WAF then serves the new cert).
- **Apply resolves by portal name** over `listAllCertificates` (all types, paginated by 100) — works for certs uploaded by hand in the portal. `planApply` (pure, unit-tested) refuses before any API call: unknown name (with case-insensitive *did you mean*), unknown id, duplicate names on the platform (asks for `certificate_id`), CPManaged certs (their `certificateFileName` is null), SAN not covering the domain, expired (`expirationDate`; **status stays `ISSUED` after expiry**), not `ISSUED`, domain not an asset domain (from `listWebAssets`), URL instead of hostname, duplicate domain, both/neither of certificate/certificate_id. Already linked → SKIP.
- **Never link blind**: an unknown `certificateId` makes `linkSaasCertificate` fail with "This is embarrassing…" **and unlink the domain from its current cert in the draft** (observed Dec 2026). `guardedMutation` + `finishRun` are the safety net: a dirty run does not publish and discards its draft when no foreign changes were there.
- **PFX**: the portal converts it to PEM in the browser; the API payload is the same. We use the `openssl` CLI (password via env var, `-legacy` retry).
- **Hybrid AES-CBC + RSA-OAEP** — see `encryptPrivateKey`. IV base64 is concatenated at the **start** of the ciphertext base64. The portal's PEM form encrypts the key file as a `data:` URL, its PFX form the raw PEM key (what we do); the backend accepts both.
- **`sensitiveFieldName: "nexusCertificate"`** binds the `getPublicKey` key to the right secret type.
- **`createSaasCertificate.domain`** is mandatory but does not link.
- **Idempotent upload**: before creating, `listSaasCertificates(domain, region)` + `getFile` look for an identical leaf; if found the upload is skipped.
- **Publish is awaited via the `PublishPolicy` task** (as the portal does), not `getUnenforcedPublishedSessions`; enforcing before that task finishes enforces the old state ("Certificate issued. Enforce policy to proceed").
- **Local validation + normalisation before any API call** (`prepareMaterial`, `certCovers`, openssl CLI): leaf = cert matching the key, chain rebuilt by subject/issuer (wrong order OK, unrelated certs dropped), validity dates, SAN covers the domain (wildcard = one label). Output canonical: LF, key in PKCS#8. Self-signed / leaf-only / < 30 days / reordered are warnings. Tested with RSA + ECDSA (LE), PKCS#1, `EC PARAMETERS`+`EC PRIVATE KEY`, CRLF, reversed chain, legacy and password-less PFX.
- **`listSaasCertificates` filters**: always pass `region`; the `domain` filter alone returns nothing for wildcard certs. Paging (`offset`/`limit`) works.
- **Backend behaviour observed in tests (Dec 2026)**: accepts self-signed certs; accepts a `domain` in `createSaasCertificate` that is not an asset; refuses a second upload of a cert already assigned to a domain (*"This certificate is already assigned to … No new certificate was added."*, draft untouched); expired cert → opaque "failed-add-sensitive-field / This is embarrassing"; link to a non-asset domain → `domain-not-found`. `listSaasCertificates.domains` is the reliable way to see what is linked where (`getDeployment.certificateFingerprint` is not a plain hash of the cert). After a link, `getDeployment` shows the domain `UPDATING` for a few minutes before the WAF serves the new cert.
- **Re-runs are idempotent**: upload skipped when the leaf is already there; apply SKIP when already linked; nothing changed → no publish/enforce.
- A failure in one cert/link does NOT abort the batch.

### `enforce-checkpoint-wafsaas.ts`

- Thin wrapper over `client.publishAndEnforce({ force })`: draft → publish (wait `PublishPolicy` task) → enforce (wait `EnforcePolicy` task); only "published, not enforced" → enforce only; nothing → nothing (unless `--force`). `--status` is read-only.

### `lib/waf-api.ts`

- Queries retried on network errors / 5xx; **mutations never** (could duplicate). Exception: *"current session is publishing"* (another publish running with the same API key — blocks e.g. `listSaasCertificates`, not `getWafAssets`/`sessionStatus`) is rejected before processing, so every operation waits and retries (5 s × 12).
- GraphQL errors come with HTTP 200 → thrown as `WafApiError` (with `extensions.code`). Gateway HTML / non-JSON → clear error.
- `waitForTask` never treats a polling error as "done"; gives up after 5 consecutive errors or the timeout.
- `guardedMutation(what, fn)`: failure = throw / `null` / `false` (`void` = success). On failure compares the draft count before/after; growth (or unknown) sets `client.dirty`, and scripts must not publish a dirty run.
- **CPManaged certs** stay `PENDING_VALIDATION` with `validationRecord: null` in `listSaasCertificates` until DNS validation is done in the portal — the scripts do not handle that step.

---

## Common pitfalls in this folder

- **YAML parsing**: the scripts use `jsr:@std/yaml`. A stray tab or wrong indentation aborts before the API is touched. The `console.log("config:", …)` at the start of each script is the easiest checkpoint.
- **Profile name vs UUID**: configure the profile by name in YAML; the script resolves the UUID via `ProfilesName`. If the lookup fails, check that the API key tenant matches the profile's tenant.
- **Cert / key file paths in YAML** are resolved relative to the cwd at run time, not the script directory. Always `cd` into `waf-assets-automated/` (or pass absolute paths) before running.
- **Mixing BYOC + CPManaged in the same batch** is fine. The BYOC ones remain "Certificate pending" until `upload-certificates-…` + `apply-certificates-…` run.
