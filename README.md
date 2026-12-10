# Repo based on 
https://github.com/mkol5222/waf-assets-automated/tree/main

# WAF SaaS Deployment and Certificate Upload Scripts

This repository contains three Deno/TypeScript scripts to automate the management of assets (web applications) and certificates in **Check Point CloudGuard WAF SaaS / Infinity Next**:

- `deploy-assets-checkpoint-waf-saas.ts` — creates assets from `assets.yaml`.
- `upload-certificate-checkpoint-wafsaas.ts` — uploads BYOC (Bring Your Own Cert) certificates from `certificates.yaml`.
- `enforce-checkpoint-wafsaas.ts` — standalone publish + enforce helper, useful to apply pending changes left from a previous run (e.g. when the portal shows *"Certificate issued. Enforce policy to proceed."*).

All three use the shared client in `lib/waf-api.ts` to talk to the GraphQL API of the Infinity Portal (`/app/waf/graphql`), and read their credentials from the `.env` file.

> **Note about the API**: this code follows the current API shape verified against the portal. The old mutations `addSensitiveField`, `updateDomainCertificate` and `publishChanges` have been replaced by `createSaasCertificate`, `linkSaasCertificate` and `asyncPublishChanges` respectively. The public Postman collection in `CheckPointSW/infinitynext-mgmt-api-resources` may be out of date.

---

## Dependencies

```bash
# Install Deno - https://docs.deno.com/runtime/getting_started/installation/
curl -fsSL https://deno.land/install.sh | sh

# Install dotenvx - https://dotenvx.com/
curl -fsS https://dotenvx.sh | sudo sh

# Reopen the terminal so the new PATH is picked up
exit

# Verify versions
deno --version
dotenvx --version
```

---

## Scripts overview

### 1. `deploy-assets-checkpoint-waf-saas.ts`

```bash
dotenvx run -- deno run -A deploy-assets-checkpoint-waf-saas.ts [--dry-run] [--no-enforce]
```

1. **Local validation** of `assets.yaml` before any API call. An invalid entry is reported and skipped; the rest of the batch goes on. The checks:
   - `name` is required and unique in the file;
   - `domain` is one or more `http(s)://` URLs (comma-separated string or YAML list), normalised to a lowercase host with no trailing `/`, and not repeated across entries;
   - `owncertificate` is a real boolean (`"yes"` is rejected);
   - `upstream` is a URL;
   - `host` is a valid hostname.
2. **Plan** against the tenant (`getWafAssets`, paginated), printed before doing anything:

   | Plan line | Meaning |
   |-----------|---------|
   | `CREATE` | New asset (BYOC or CPManaged according to `owncertificate`). |
   | `EXISTS` | An asset with that name exists → skipped. Differences in upstream or URLs are reported as warnings but **never changed**. |
   | `HOST` | The asset exists and `host` differs from the current Host header → it is updated (`updateWebApplicationProxySetting`). |
   | `CONFLICT` | A URL already belongs to **another** asset → not created (the backend would reject it or mix up two apps). |

3. `--dry-run` stops here, changing nothing.
4. Executes the plan:
   - `validateName`, then `newAssetByWizard` for each new asset;
   - the optional Host header for new assets, and the update for existing ones.

   A failure on one asset does not stop the batch.
5. **A single publish + enforce at the end** (`--no-enforce` leaves the changes pending for `enforce-checkpoint-wafsaas.ts`).

The real region of the profile is always used. If `configuration.region` differs, the script warns and ignores it.

If the tenant already had unpublished changes before the run (for example, someone working in the portal), the script warns that they will be published too, and never discards them.

#### Key functions

- `validateAssets(raw)` / `normalizeUrl(url)`: local validation.
- `buildPlan(desired, existing)`: the plan described above (pure, unit-tested).
- `newAssetByWizard(...)`: same payload as the portal wizard:
  - `saasCertificateType: "BYOC"` or `"CPManaged"`;
  - `stage: "Staging"`;
  - source identification via `XForwardedFor`;
  - WebApplication practice in Learn mode;
  - API protection disabled.
- `setHostHeader(...)`: adds or updates the `isSetHeader` + `setHeader=Host:<value>` proxy settings.

### 2. `upload-certificate-checkpoint-wafsaas.ts`

Manages BYOC certificates with two independent operations:

```bash
dotenvx run -- deno run -A upload-certificate-checkpoint-wafsaas.ts [upload|apply|all] [--no-enforce]
```

| Mode | What it does |
|------|--------------|
| `upload` | Creates the certificates in `certificates:` (`createSaasCertificate`). PEM or PFX. Does **not** link them to any asset. Several certificates in one run. |
| `apply` | Links certificates to asset domains according to `apply:` (`linkSaasCertificate`). Works with certificates uploaded in this run, in a previous run or from the portal: the same call the portal makes for "use an existing certificate". |
| `all` *(default)* | `upload` then `apply`. |

Upload steps per certificate:

1. Loads the material. PFX is converted to PEM with the `openssl` CLI (`-clcerts` leaf, `-cacerts` chain, `-nodes` key; retries with `-legacy` for old PFX files). The portal does the same conversion in the browser, so the API payload is identical for PEM and PFX.
2. **Local validation** (with `openssl`), because the backend does not catch most problems:
   - blocking: private key does not match the certificate, certificate expired or not yet valid, `domain` not covered by the SAN, encrypted key, wrong/missing PFX password, unreadable files;
   - warnings: self-signed certificate (the backend accepts it), no intermediates, expires in < 30 days.
   - normalisation: the leaf is the certificate matching the private key and the chain is rebuilt in leaf → intermediate order (a fullchain in the wrong order works, unrelated certs are dropped); CRLF → LF; the key is converted to PKCS#8 (accepts PKCS#1 `RSA PRIVATE KEY`, `EC PRIVATE KEY` with or without `EC PARAMETERS`). RSA and ECDSA certificates are supported; legacy (3DES/RC2) and password-less PFX files too.
3. Skips the upload if a certificate with the same leaf is already on the platform (idempotent re-runs).
4. Asks for the RSA public key (`getPublicKey`, `sensitiveFieldName: "nexusCertificate"`) and encrypts the private key with **AES-CBC + RSA-OAEP**.
5. `createSaasCertificate` → `certificateId`. The certificate is created under the YAML `name` (see *Certificate `name`* below). The `domain` field is mandatory but does not link the certificate. An upload alone already leaves pending changes in the session, so it needs publish + enforce too.

For each entry, apply:
1. checks locally that the certificate covers the domain;
2. skips domains already linked to that certificate, so a rerun with no changes does no publish/enforce;
3. resolves the entry to a `certificateId`, either:
   - from the leaf of a `certificates:` entry, looked up with `listSaasCertificates(domain)` + `getFile`, or
   - from an explicit `certificate_id`, which must be a BYOC certificate on the platform that covers the domain;
4. calls `linkSaasCertificate(domain, certificateId)`.

Linking a domain to a different certificate replaces the previous one; the old certificate stays on the platform, unlinked.

> **Why `certificate_id` is checked first**: `linkSaasCertificate` with an unknown id fails with a generic back-end error, **and** it unlinks the domain from its current certificate in the draft. Publishing that draft would leave the domain without a certificate. See *Failures that leave residue* below.

**Long runs**: the login token lasts 30 minutes; the script renews it automatically 2 minutes before expiry and retries once on HTTP 401, so batches of hundreds of certificates do not break halfway.

**Enforcement**: a single publish + enforce at the end of the run, only if something changed. Same sequence as the portal: `asyncPublishChanges` → poll the `PublishPolicy` task until `Succeeded` (and `publishData.isValid`) → `enforcePolicy` → poll the `EnforcePolicy` task. `--no-enforce` leaves the changes pending, so you can e.g. `upload` now, `apply` later and enforce once with `enforce-checkpoint-wafsaas.ts`.

#### Key functions

- `getEncryptionPublicKey(profileId, region)` — backend public key used for encryption.
- `encryptPrivateKey(privateKey, publicKeyPem)` — hybrid AES + RSA encryption.
- `createSaasCertificate(...)` — creates the certificate object (replaces the old `addSensitiveField`).
- `linkSaasCertificate(domain, certificateId)` — links cert ↔ domain (replaces the old `updateDomainCertificate`). Also used to reuse an existing certificate.
- `listSaasCertificates(domain, region)` + `getFilePem(fileId)` — certificates usable for a domain (SAN/wildcard match) and their stored PEM.

### 3. `enforce-checkpoint-wafsaas.ts`

```bash
dotenvx run -- deno run -A enforce-checkpoint-wafsaas.ts [--status] [--force]
```

- *(no flag)*: publishes only if there are draft changes, and enforces only if something is pending:
  - draft changes → publish, then enforce;
  - only "published, not enforced" → enforce only;
  - nothing pending → does nothing.
- `--status`: shows the draft count and the published-not-enforced count, and changes nothing.
- `--force`: enforces even if nothing is reported as pending. Useful when the portal shows *"Certificate issued. Enforce policy to proceed."*.

### Shared client: `lib/waf-api.ts`

| Behaviour | Detail |
|-----------|--------|
| Token | Renewed 2 minutes before it expires (the JWT lasts 30 minutes). On HTTP 401, one re-login and retry. |
| Timeouts | 60 s per request. |
| Error detection | GraphQL errors arriving with HTTP 200, and non-JSON bodies (for example a gateway 502 HTML page), become a clear error. |
| Queries | Retried on network errors and 5xx. |
| Mutations | **Never** retried, because a retry could duplicate the change. |
| Publish in progress | While a publish is running with the same API key, some operations (for example `listSaasCertificates`) are rejected with *"current session is publishing"*. Every operation waits and retries (5 s × 12), mutations included, because the backend rejected the call before processing it. |
| Task polling | Never takes an error for "finished". |
| `publishAndEnforce` | Follows the portal order: `asyncPublishChanges` → wait for the `PublishPolicy` task (`Succeeded` and `isValid`) → `enforcePolicy` → wait for the `EnforcePolicy` task. |
| Failed-mutation check (`guardedMutation`) | After a failed mutation, compares the number of draft changes before and after. If it grew, or cannot be checked, the run is marked *dirty*. |

### Failures that leave residue

The backend can return an error and **still** leave a change in the draft. One case was observed: `linkSaasCertificate` with an unknown id.

In that situation `deploy` and `upload`:
- do **not** publish;
- discard the draft if it only contained this run's changes. Successful items from the same run are discarded too, but a rerun creates them again, because the scripts are idempotent;
- leave the draft untouched if it already had other people's changes, and ask you to review it in the portal.

### Exit codes (all three scripts)

| Code | Meaning |
|------|---------|
| `0` | Everything OK (including "nothing to do"). |
| `1` | At least one item failed, a conflict was found, or the publish/enforce failed. The last line of the run is a summary. |
| `2` | Configuration or usage error (missing `.env` variables, malformed YAML, unknown profile, unknown flag). Nothing is touched. |

---

## Configuration files

### 1. `.env`

Credentials and endpoint of the Infinity Portal. **Never commit to git.**

```
WAFKEY=<your_client_id>
WAFSECRET=<your_access_key>
WAFAUTHURL=https://cloudinfra-gw.portal.checkpoint.com/auth/external
```

Credentials are generated in *Infinity Portal → Global Settings → API Keys*, with service "Web Application & API Protection".

### 2. `assets.yaml`

Defines the assets that `deploy-assets-...` will create.

```yaml
configuration:
  profile: "<profile_name>"
  region: "<region>"

assets:
  - name: "<asset_name>"
    domain: "<https_url1, https_url2, ...>"
    owncertificate: <true|false>
    upstream: "<upstream_url>"
    host: "<optional_host_header>"
```

- `profile` — name of the AppSecSaaS profile (not the UUID; the script resolves it).
- `region` — e.g. `eu-west-1`.
- `name` — unique asset name.
- `domain` — one or more URLs (comma-separated string or YAML list), each `https://...`. Normalised (lowercase host, no trailing `/`).
- `owncertificate`:
  - `true` → BYOC mode (Bring Your Own Cert). The certificate must be uploaded later with the other script. Sent as `saasCertificateType: "BYOC"`.
  - `false` → Check Point–managed certificate (auto-provisioned). Sent as `saasCertificateType: "CPManaged"`.
- `upstream` — backend URL the WAF forwards traffic to.
- `host` *(optional)* — Host header value sent to the upstream. Useful when the upstream LB does virtual-host routing on a different hostname than the public domain (e.g. AWS ELB routing on the internal hostname). When set, the script applies it via `updateWebApplicationProxySetting` after the asset is created.

### 3. `certificates.yaml`

```yaml
configuration:
  profile: "<profile_name>"
  region: "<region>"

certificates:                       # used by `upload`
  - name: "<certificate_name>"      # name shown in the portal; UNIQUE on the platform
    domain: "<existing_asset_domain>"   # required by the API, covered by the SAN; does not link
    cert_pem: "<path_to_fullchain_pem>" # PEM: leaf + intermediates
    cert_key: "<path_to_privkey_pem>"   # PEM: no passphrase
  - name: "<certificate_name>"
    domain: "<existing_asset_domain>"
    cert_pfx: "<path_to_pfx>"           # or PFX
    pfx_password_env: "<ENV_VAR>"       # env var holding the PFX password (e.g. in .env)

apply:                              # used by `apply`
  - domain: "<asset_domain>"
    certificate: "<certificate_name>"   # name from certificates:
  - domain: "<asset_domain>"
    certificate_id: "<uuid>"        # or an explicit certificateId
```

**Certificate `name`:**
- It is the name the certificate gets in the portal (*Select Certificate* list), and also the reference used in `apply:`. Choose any name you like.
- It must be **unique on the platform**: uploading a *different* certificate under a name that already exists is rejected by the backend (*"Custom object with name '…' already exist"*), and the script explains it.
- **Renewals:** a renewed certificate is a new certificate, so give it a **new name** (for example `shop-2027` after `shop-2026`) and point the `apply:` entries to it. The old certificate stays on the platform, unlinked, until you delete it in the portal.
- Uploading the *same* certificate again is harmless: the script detects it and reuses the existing one (if forced, the backend also refuses it with *"This certificate is already assigned to …"*).

The legacy `urls:` format (`url`/`domain`/`cert_pem`/`cert_key`) is still accepted and converted to `certificates:` + `apply:`; entries sharing the same PEM files are uploaded once and linked to every domain.

---

## Recommended execution order

1. Create assets with own certificate (BYOC):
   ```bash
   dotenvx run -- deno run -A deploy-assets-checkpoint-waf-saas.ts
   ```
2. Upload certificates and link them to the freshly created domains:
   ```bash
   dotenvx run -- deno run -A upload-certificate-checkpoint-wafsaas.ts            # upload + apply
   # or separately, with a single enforce at the end:
   dotenvx run -- deno run -A upload-certificate-checkpoint-wafsaas.ts upload --no-enforce
   dotenvx run -- deno run -A upload-certificate-checkpoint-wafsaas.ts apply
   ```
3. *(Only if the portal still shows pending changes — usually not needed)* Force a publish + enforce:
   ```bash
   dotenvx run -- deno run -A enforce-checkpoint-wafsaas.ts
   ```

If every asset is `owncertificate: false` (managed by the WAF), only step 1 is needed.

Each run produces a timestamped log in the current directory:

- `YYYY-MM-DD-HH-MM_deploy-assets_output.log`
- `YYYY-MM-DD-HH-MM_upload-certificates_output.log`
- `YYYY-MM-DD-HH-MM_enforce_output.log`

Tip: run `deploy-assets-checkpoint-waf-saas.ts --dry-run` first to review the plan.

---

## Tests

```bash
deno test -A tests/
```

The tests run offline, with no tenant needed:
- `tests/api_test.ts`: the API client against a local mock:
  - 401, 5xx, timeouts, GraphQL errors, publish in progress;
  - task polling;
  - publish/enforce decisions;
  - failed-mutation residue.
- `tests/certs_test.ts`: certificate validation against a throwaway PKI generated with `openssl` (RSA, EC, PKCS#1, CRLF, reordered chains, PFX, expired certificates).
- `tests/deploy_validation_test.ts`: YAML validation and the deploy plan.

[tests/TEST-PLAN.md](tests/TEST-PLAN.md) lists every case, including the live ones run against a real tenant.

---

## Large-load optimization

The deploy and upload scripts run `publishAndEnforce` **only once at the end of the loop**, not per element. This drastically reduces total runtime when processing tens or hundreds of assets/certificates, because the `publish + enforce + waitForTask` flow can take from 30 seconds to several minutes per iteration. The scripts also:

- Skip assets that already exist (`getWafAssets`, paginated by 100, + filter by name), certificates already uploaded and links already in place: a rerun with nothing to do does not publish.
- Accumulate non-fatal errors (a failing cert → log and move on) without aborting the whole batch.

---

## Security

- **Private key encryption**: certificates are uploaded with a hybrid AES-CBC + RSA-OAEP encryption. The private key is encrypted with AES-256, and the AES key is encrypted with the RSA public key the backend hands out via `getPublicKey`. Only Check Point can decrypt the bundle. The public part of the certificate (PEM) travels in clear because it is not a secret.
- **Do not commit** `.env`, `assets.yaml`, `certificates.yaml`, or any `.pem` files containing sensitive material.
- Restrictive permissions locally: `chmod 600 .env *.pem`.
- Rotate the Infinity Portal API keys periodically.

---

## Notes about the GraphQL operations

| Operation                  | Old                            | Current                       |
|----------------------------|--------------------------------|-------------------------------|
| List assets                | `getAssets` (`AssetsName`)     | `getWafAssets` (`WafAssetsName`, filter `class:["workload"]`) |
| Upload cert (encrypted)    | `addSensitiveField`            | `createSaasCertificate` (BYOC) |
| Link cert → domain         | `updateDomainCertificate`      | `linkSaasCertificate(domain, certificateId)` |
| Publish changes            | `publishChanges` (sync)        | `asyncPublishChanges`         |
| Enforce policy             | `enforcePolicy`                | `enforcePolicy` (unchanged)   |
| AES + RSA-OAEP encryption  | same                           | same                          |
| Name pre-flight            | —                              | `validateName(name, type: Asset)`: only returns false for a name already used by another **asset** (practice or profile names are allowed) |
| Host header rewrite        | n/a                            | `updateWebApplicationProxySetting` (`isSetHeader` + `setHeader=Host:<value>`) |
