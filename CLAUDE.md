# waf-assets-automated — Claude context

Python CLI (`waf-assets`) that creates **Web Application assets**, uploads **BYOC certificates** and links them to assets in Check Point CloudGuard WAF SaaS / Infinity Next, plus a standalone publish+enforce helper. User-facing docs are in [README.md](README.md).

---

## What is here

| File | Purpose |
|------|---------|
| `src/waf_assets/api.py` | Shared API client used by every command: login/token renewal, timeouts, error handling, retries, task polling, `publish_and_enforce`, `guarded_mutation`, `finish_run`, YAML/profile/`.env` helpers, logger. **Put API plumbing here, not in the commands.** |
| `src/waf_assets/deploy.py` | `waf-assets deploy`: validates `assets.yaml`, builds a plan against the tenant (CREATE / EXISTS / HOST / CONFLICT), creates assets (BYOC or CPManaged from `owncertificate`), adds/updates the Host header. `--dry-run`, `--no-enforce`. Single publish+enforce at end of batch. |
| `src/waf_assets/certs.py` | Certificate code shared by upload and apply: load/validate/normalise PEM/PFX (`cryptography`), hybrid encryption, certificate API calls, `list_all_certificates`, and the pure `plan_apply`. |
| `src/waf_assets/upload.py` | `waf-assets upload`: uploads BYOC certs from `certificates.yaml` (`createSaasCertificate`, PEM or PFX) under their YAML `name` (= portal name). Never links. `--no-enforce`. |
| `src/waf_assets/apply.py` | `waf-assets apply`: links certs already on the platform to asset domains from `apply.yaml`, by **portal name** or `certificate_id` — no files/keys needed. Plan LINK / SKIP / ERROR, `--dry-run`, `--no-enforce`. |
| `src/waf_assets/enforce.py` | `waf-assets enforce`: publishes the draft if any, enforces if anything is pending. `--status` (read-only), `--force` (enforce even if nothing is reported pending, e.g. *"Certificate issued. Enforce policy to proceed."*). |
| `src/waf_assets/cli.py` | argparse entry point; global `--env-file`, per-command `-f/--file`; maps `ConfigError` → exit 2, any other error → one-line message + exit 1. |
| `tests/` | `uv run pytest` — offline (`httpx.MockTransport` + throwaway PKI). `TEST-PLAN.md` lists offline and live cases with results. |
| `pyproject.toml`, `uv.lock` | Python ≥ 3.10; deps `httpx`, `PyYAML`, `cryptography`; dev dep `pytest`. |
| `assets.yaml`, `certificates.yaml`, `apply.yaml` | Generic samples (`example.com`). See below. |
| `.env` | Secrets (`WAFAUTHURL` / `WAFKEY` / `WAFSECRET`). Gitignored. Loaded by `load_env_file`; variables already in the environment win. |
| `*.pem`, `*.key`, `*.crt`, `*.cer`, `*.pfx` | Certificate material. Gitignored. |
| `*_deploy-assets_output.log`, `*_upload-certificates_output.log`, `*_apply-certificates_output.log`, `*_enforce_output.log` | Per-run append-only logs. Gitignored. |

Exit codes (all commands): `0` OK / nothing to do, `1` some item, conflict or publish/enforce failed, `2` config/usage error (nothing touched).

Do not put client names, tenant/profile names or real domains in committed files: samples and docs use `example.com`.

---

## Recommended execution order

```bash
# 1. Create assets (BYOC ones will have no cert yet)
uv run waf-assets deploy

# 2. Upload certificates, then link them (one publish+enforce at the end)
uv run waf-assets upload --no-enforce
uv run waf-assets apply --dry-run
uv run waf-assets apply

# 3. Only if the portal still shows pending changes — usually not needed
uv run waf-assets enforce
```

If every asset is `owncertificate: false` (CPManaged), step 1 alone is sufficient.

---

## `assets.yaml` schema

```yaml
configuration:
  profile: "<profile_name>"        # AppSecSaaS profile name (UUID resolved by the tool)
  region: "<region>"               # e.g. eu-west-1

assets:
  - name: "<asset_name>"           # unique asset name
    domain: "<url1, url2, ...>"    # comma-separated https://… URLs, or a YAML list
    owncertificate: <true|false>   # true → BYOC, false → CPManaged
    upstream: "<upstream_url>"     # backend the WAF forwards to
    host: "<optional_host_value>"  # optional Host header rewrite (added via
                                   # updateWebApplicationProxySetting)
```

When `host` is set, deploy applies it after creation by sending two proxy items: `isSetHeader=true` and `setHeader=Host:<value>`. On an existing asset whose Host differs, the items are updated (plan line `HOST`). A failure on Host header does NOT undo the asset creation — both outcomes are logged separately.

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

## Command-specific notes

### `deploy`

- **Validation before any API call** (`validate_assets`): invalid entries are skipped with an error, the rest go on. URLs normalised by `normalize_url`, which mimics the WHATWG URL parser (lowercase/punycode host, default port dropped, dot segments resolved, no trailing `/`, empty `?`/`#` ignored; credentials, query, fragment rejected). Duplicates of name/URL inside the YAML rejected; `owncertificate` must be a real boolean.
- **Plan** (`build_plan`, pure + unit-tested): `CREATE`; `EXISTS` (by exact name — upstream/URL drift is only **warned**, never changed); `HOST` (Host header differs → update); `CONFLICT` (URL owned by another asset → not created). `--dry-run` prints the plan and stops.
- **Region**: the profile's real region from `ConfigProfiles` is used; a different `configuration.region` is warned and ignored.
- **`validateName(name, type: Asset)`** only returns false for a name already taken by another *asset* — practice/profile names are accepted. Mostly a race guard, since existing names are already `EXISTS`.
- **`newAssetByWizard` quirks** (`wizard_variables`): the body mirrors what the portal posts. Defaults applied:
  - `stage: "Staging"`, `state: "Active"`.
  - Source identification via `XForwardedFor` (override if the asset sits behind a different proxy).
  - Default practices: WebApplication (Learn + WebAttacks AccordingToPractice + IPS AccordingToPractice), APIProtection (all Disabled). No AIGuard block.
  - `profileInput.region` must be the profile's real region; `deployCertificateManually` follows `owncertificate`.
- **Single publish/enforce** at the end, via `client.publish_and_enforce()` — publishes only if the draft has changes, enforces if anything is pending; nothing pending → no publish/enforce.
- **Pre-existing draft** (someone in the portal / previous failed run): warned; it gets published with ours and is never auto-discarded.
- **Rollback**: if publish fails and nothing was published and there was no pre-existing draft, `discardChanges`.

### Certificates (`certs.py`, `upload`, `apply`)

- **Flow verified against portal HARs (Dec 2026)**, PEM and PFX: `getPublicKey` → `createSaasCertificate` → `linkSaasCertificate` (domain A) → reuse: `linkSaasCertificate` (domain B) → `asyncPublishChanges` → `getTask` until `Succeeded` → `enforcePolicy`. `upload --no-enforce` + `apply` gives a single publish+enforce (apply publishes any pending draft, with a warning).
- **Names**: the YAML `name` is sent as `certFileName` and `keyFileName`, so it is the name shown in the portal (`listSaasCertificates.certificateFileName`). The portal itself uses `<file>_DD-Mon-YYYY_HH:MM:SS`; we deliberately use the plain name. **Names are unique on the platform**: a different cert with an existing name → *"Custom object with name '…' already exist"* (mapped by `explain_create_error`). Renewal = new name + point `apply.yaml` to it (tested live: plan shows `replaces "<old>"`, WAF then serves the new cert).
- **Apply resolves by portal name** over `list_all_certificates` (all types, paginated by 100) — works for certs uploaded by hand in the portal. `plan_apply` (pure, unit-tested) refuses before any API call: unknown name (with case-insensitive *did you mean*), unknown id, duplicate names on the platform (asks for `certificate_id`), CPManaged certs (their `certificateFileName` is null), SAN not covering the domain, expired (`expirationDate`; **status stays `ISSUED` after expiry**; an unparseable date is an error too), not `ISSUED`, domain not an asset domain (from `list_web_assets`), URL instead of hostname, duplicate domain, both/neither of certificate/certificate_id. Already linked → SKIP.
- **Never link blind**: an unknown `certificateId` makes `linkSaasCertificate` fail with "This is embarrassing…" **and unlink the domain from its current cert in the draft** (observed Dec 2026, re-verified live with this tool). `guarded_mutation` + `finish_run` are the safety net: a dirty run does not publish and discards its draft when no foreign changes were there.
- **PFX**: the portal converts it to PEM in the browser; the API payload is the same. We use `cryptography`'s `pkcs12` (modern AES and legacy 3DES/RC2; an empty password is tried as `None` and `b""`).
- **Hybrid AES-CBC + RSA-OAEP** — see `encrypt_private_key`. IV base64 is concatenated at the **start** of the ciphertext base64. `getPublicKey` is accepted with or without PEM armour (decoded as DER SPKI). The portal's PEM form encrypts the key file as a `data:` URL, its PFX form the raw PEM key (what we do); the backend accepts both.
- **`sensitiveFieldName: "nexusCertificate"`** binds the `getPublicKey` key to the right secret type.
- **`createSaasCertificate.domain`** is mandatory but does not link.
- **Idempotent upload**: before creating, `listSaasCertificates(domain, region)` + `getFile` look for an identical leaf; if found the upload is skipped.
- **Publish is awaited via the `PublishPolicy` task** (as the portal does), not `getUnenforcedPublishedSessions`; enforcing before that task finishes enforces the old state ("Certificate issued. Enforce policy to proceed").
- **Local validation + normalisation before any API call** (`prepare_material`, `cert_covers`): leaf = cert matching the key, chain rebuilt by subject/issuer (wrong order OK, unrelated certs dropped), validity dates, SAN covers the domain (wildcard = one label). Output canonical: LF, key in PKCS#8. Self-signed / leaf-only / < 30 days / reordered are warnings. Tested with RSA + ECDSA, PKCS#1, `EC PARAMETERS`+`EC PRIVATE KEY`, CRLF, reversed chain, legacy and password-less PFX.
- **`listSaasCertificates` filters**: always pass `region`; the `domain` filter alone returns nothing for wildcard certs. Paging (`offset`/`limit`) works.
- **Backend behaviour observed in tests (Dec 2026)**: accepts self-signed certs; accepts a `domain` in `createSaasCertificate` that is not an asset; refuses a second upload of a cert already assigned to a domain (*"This certificate is already assigned to … No new certificate was added."*, draft untouched); expired cert → opaque "failed-add-sensitive-field / This is embarrassing"; link to a non-asset domain → `domain-not-found`. `listSaasCertificates.domains` is the reliable way to see what is linked where. After a link, `getDeployment` shows the domain `UPDATING` for a few minutes before the WAF serves the new cert; its `recordValue` can be a CNAME or an IP list `a|b`. `listSaasCertificates` can answer HTTP 504 right after an enforce (absorbed by the query retries).
- **Re-runs are idempotent**: upload skipped when the leaf is already there; apply SKIP when already linked; nothing changed → no publish/enforce.
- A failure in one cert/link does NOT abort the batch (any exception in one entry fails that entry only).

### `enforce`

- Thin wrapper over `client.publish_and_enforce(force=...)`: draft → publish (wait `PublishPolicy` task) → enforce (wait `EnforcePolicy` task); only "published, not enforced" → enforce only; nothing → nothing (unless `--force`). `--status` is read-only.

### `api.py`

- Queries retried on network errors / 5xx; **mutations never** (could duplicate). Exception: *"current session is publishing"* (another publish running with the same API key — blocks e.g. `listSaasCertificates`, not `getWafAssets`/`sessionStatus`) is rejected before processing, so every operation waits and retries (5 s × 12).
- GraphQL errors come with HTTP 200 → raised as `WafApiError` (with `extensions.code`). Gateway HTML / non-JSON → clear error.
- `wait_for_task` never treats a polling error as "done"; gives up after 5 consecutive errors or the timeout.
- `guarded_mutation(what, fn)`: failure = exception or `False` (a `None` return is success, so failures must raise). On failure compares the draft count before/after; growth (or unknown) sets `client.dirty`, and commands must not publish a dirty run.
- `load_env_file`: plain `.env` syntax; refuses dotenvx-encrypted values unless already decrypted in the environment (`dotenvx run -- waf-assets …`). An explicit `--env-file` that does not exist is a ConfigError.
- **CPManaged certs** stay `PENDING_VALIDATION` with `validationRecord: null` in `listSaasCertificates` until DNS validation is done in the portal — the tool does not handle that step.
- Tests inject `transport=httpx.MockTransport(...)` and `sleep=` into `WafClient`; commands accept `client=` for the same purpose.

---

## Common pitfalls in this folder

- **YAML parsing**: PyYAML `safe_load`. A stray tab or wrong indentation aborts with a ConfigError before the API is touched.
- **Profile name vs UUID**: configure the profile by name in YAML; the tool resolves the UUID via `ConfigProfiles`. If the lookup fails, check that the API key tenant matches the profile's tenant (the error lists the available profiles).
- **Cert / key file paths in YAML** are resolved relative to the cwd at run time. Always run from the folder with the YAML files (or pass absolute paths).
- **Mixing BYOC + CPManaged in the same batch** is fine. The BYOC ones remain "Certificate pending" until `upload` + `apply` run.
