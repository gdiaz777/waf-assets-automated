# Repo based on 
https://github.com/mkol5222/waf-assets-automated/tree/main

# WAF SaaS Deployment and Certificate Upload Scripts

This repository contains three Deno/TypeScript scripts to automate the management of assets (web applications) and certificates in **Check Point CloudGuard WAF SaaS / Infinity Next**:

- `deploy-assets-checkpoint-waf-saas.ts` — creates assets from `assets.yaml`.
- `upload-certificate-checkpoint-wafsaas.ts` — uploads BYOC (Bring Your Own Cert) certificates from `certificates.yaml`.
- `enforce-checkpoint-wafsaas.ts` — standalone publish + enforce helper, useful to apply pending changes left from a previous run (e.g. when the portal shows *"Certificate issued. Enforce policy to proceed."*).

Both speak the GraphQL API of the Infinity Portal (`/app/waf/graphql`) and consume credentials from the `.env` file.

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

Deploys assets to the configured AppSecSaaS profile. For each asset in the YAML:

1. Checks whether it already exists (`getWafAssets` with the `class: ["workload"]` filter). If it exists, the asset is skipped.
2. Pre-flights `validateName` to verify the name does not collide with another object.
3. Creates the asset with `newAssetByWizard`, choosing between an own certificate (BYOC) or a WAF-managed certificate based on the `owncertificate` flag in the YAML.
4. **At the end of the loop**, runs `asyncPublishChanges` + `enforcePolicy` ONCE to publish all the new assets in a single batch (large-load optimization).

#### Key functions

- `loadConfig(filename)` — loads and parses a YAML file.
- `wafLogin(url, clientId, accessKey)` — authenticates against the Infinity Portal and returns the JWT.
- `wafProfiles()` — resolves the profile UUID from its name.
- `getWafAssets(matchSearch)` — lists existing assets (replaces the old `getAssets`).
- `validateName(name)` — name uniqueness pre-flight.
- `newAssetByWizard(...)` — single creation function, parameterised with `ownCertificate: boolean`. Internally sends `saasCertificateType: "BYOC"` or `"CPManaged"`.
- `setHostHeader(assetId, host)` — applies the optional Host header rewrite via `updateWebApplicationProxySetting` (only invoked when `host` is provided in the YAML).
- `asyncPublishChanges()`, `getUnenforcedPublishedSessions()`, `waitForPublishedSession()`, `enforcePolicy()`, `waitForTask(id)`, `publishAndEnforce()` — publish flow. `publishAndEnforce` ALWAYS calls `enforcePolicy` even when the wait for a published session times out, because cert/asset changes can need enforcement without showing up in `getUnenforcedPublishedSessions`.
- `discardChanges()` — rollback if publish fails.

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
5. `createSaasCertificate` → `certificateId`. The `domain` field is mandatory but does not link the certificate. An upload alone already leaves pending changes in the session, so it needs publish + enforce too.

Apply checks locally that the certificate covers the domain, skips domains already linked to that certificate (a re-run with no changes does no publish/enforce), and otherwise resolves each entry to a `certificateId` (explicit `certificate_id`, or the leaf of a `certificates:` entry looked up with `listSaasCertificates(domain)` + `getFile`) and calls `linkSaasCertificate(domain, certificateId)`. Linking a domain to a different certificate replaces the previous one (the old certificate stays on the platform, unlinked).

**Long runs**: the login token lasts 30 minutes; the script renews it automatically 2 minutes before expiry and retries once on HTTP 401, so batches of hundreds of certificates do not break halfway.

**Enforcement**: a single publish + enforce at the end of the run, only if something changed. Same sequence as the portal: `asyncPublishChanges` → poll the `PublishPolicy` task until `Succeeded` (and `publishData.isValid`) → `enforcePolicy` → poll the `EnforcePolicy` task. `--no-enforce` leaves the changes pending, so you can e.g. `upload` now, `apply` later and enforce once with `enforce-checkpoint-wafsaas.ts`.

#### Key functions

- `getEncryptionPublicKey(profileId, region)` — backend public key used for encryption.
- `encryptPrivateKey(privateKey, publicKeyPem)` — hybrid AES + RSA encryption.
- `createSaasCertificate(...)` — creates the certificate object (replaces the old `addSensitiveField`).
- `linkSaasCertificate(domain, certificateId)` — links cert ↔ domain (replaces the old `updateDomainCertificate`). Also used to reuse an existing certificate.
- `listSaasCertificates(domain, region)` + `getFilePem(fileId)` — certificates usable for a domain (SAN/wildcard match) and their stored PEM.
- `publishAndEnforce()` — publish → wait publish task → enforce → wait enforce task.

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
- `domain` — one or more URLs separated by comma, each `https://...`.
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
  - name: "<local_id>"              # referenced from apply:
    domain: "<existing_asset_domain>"   # required by the API, covered by the SAN; does not link
    cert_pem: "<path_to_fullchain_pem>" # PEM: leaf + intermediates
    cert_key: "<path_to_privkey_pem>"   # PEM: no passphrase
  - name: "<local_id>"
    domain: "<existing_asset_domain>"
    cert_pfx: "<path_to_pfx>"           # or PFX
    pfx_password_env: "<ENV_VAR>"       # env var holding the PFX password (e.g. in .env)

apply:                              # used by `apply`
  - domain: "<asset_domain>"
    certificate: "<local_id>"       # name from certificates:
  - domain: "<asset_domain>"
    certificate_id: "<uuid>"        # or an explicit certificateId
```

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

---

## Large-load optimization

Both scripts run `publishAndEnforce` **only once at the end of the loop**, not per element. This drastically reduces total runtime when processing tens or hundreds of assets/certificates, because the `publish + enforce + waitForTask` flow can take from 30 seconds to several minutes per iteration. The scripts also:

- Skip assets that already exist (`getWafAssets` + filter by name).
- Pre-flight with `validateName` before creating.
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
| Name pre-flight            | —                              | `validateName(name, "Asset")` |
| Host header rewrite        | n/a                            | `updateWebApplicationProxySetting` (`isSetHeader` + `setHeader=Host:<value>`) |
