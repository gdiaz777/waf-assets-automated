# Repo based on 
https://github.com/mkol5222/waf-assets-automated/tree/main

# WAF SaaS assets and certificates automation

`waf-assets` is a Python command line tool that automates the management of assets (web applications) and certificates in **Check Point CloudGuard WAF SaaS / Infinity Next**. It has four subcommands:

- `waf-assets deploy` — creates assets from `assets.yaml`.
- `waf-assets upload` — uploads BYOC (Bring Your Own Cert) certificates from `certificates.yaml`.
- `waf-assets apply` — links certificates already on the platform to asset domains, from `apply.yaml`. Certificates are referenced by their name in the portal; no certificate files or keys needed.
- `waf-assets enforce` — standalone publish + enforce helper, useful to apply pending changes left from a previous run (e.g. when the portal shows *"Certificate issued. Enforce policy to proceed."*).

All of them use the shared client in `src/waf_assets/api.py` (certificate code in `src/waf_assets/certs.py`) to talk to the GraphQL API of the Infinity Portal (`/app/waf/graphql`), and read their credentials from the `.env` file.

> **Note about the API**: this code follows the current API shape verified against the portal. The old mutations `addSensitiveField`, `updateDomainCertificate` and `publishChanges` have been replaced by `createSaasCertificate`, `linkSaasCertificate` and `asyncPublishChanges` respectively. The public Postman collection in `CheckPointSW/infinitynext-mgmt-api-resources` may be out of date.

---

## Installation

Requires **Python 3.10 or later**. Dependencies: `httpx`, `PyYAML` and `cryptography`, pinned in `uv.lock`. No `openssl` binary or other external tool is needed.

With [uv](https://docs.astral.sh/uv/) (recommended):

```bash
# Install uv - https://docs.astral.sh/uv/getting-started/installation/
curl -LsSf https://astral.sh/uv/install.sh | sh

# Option A: install the `waf-assets` command
uv tool install .

# Option B: run it from the repository without installing
uv run waf-assets --help
```

With pip:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install .
waf-assets --help
```

Run the commands from the folder that holds the YAML files and the `.env`.

Options shared by every command:
- `--env-file PATH` — credentials file (default `.env`). Variables already exported in the shell take precedence, so `dotenvx run -- waf-assets …` also works, including with encrypted `.env` files.
- `-f/--file PATH` (`deploy`, `upload`, `apply`) — use another YAML file instead of the default one.

---

## Commands

### 1. `waf-assets deploy`

```bash
waf-assets deploy [--dry-run] [--no-enforce]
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
5. **A single publish + enforce at the end** (`--no-enforce` leaves the changes pending for `waf-assets enforce`).

The real region of the profile is always used. If `configuration.region` differs, the tool warns and ignores it.

If the tenant already had unpublished changes before the run (for example, someone working in the portal), the tool warns that they will be published too, and never discards them.

#### Key functions

- `validate_assets(raw)` / `normalize_url(url)`: local validation.
- `build_plan(desired, existing)`: the plan described above (pure, unit-tested).
- `new_asset_by_wizard(...)`: same payload as the portal wizard:
  - `saasCertificateType: "BYOC"` or `"CPManaged"`;
  - `stage: "Staging"`;
  - source identification via `XForwardedFor`;
  - WebApplication practice in Learn mode;
  - API protection disabled.
- `set_host_header(...)`: adds or updates the `isSetHeader` + `setHeader=Host:<value>` proxy settings.

### 2. `waf-assets upload`

```bash
waf-assets upload [--no-enforce]
```

Uploads every certificate in `certificates.yaml` (PEM or PFX). It does **not** link them to any asset: that is `waf-assets apply`. Each certificate is created under its YAML `name`, which is the name shown in the portal (see *Certificate names* below).

Steps per certificate:

1. Loads the material. PFX is converted to PEM with the `cryptography` library (leaf, chain and key; modern and legacy 3DES/RC2 PFX files). The portal does the same conversion in the browser, so the API payload is identical for PEM and PFX.
2. **Local validation**, because the backend does not catch most problems:
   - **Blocking:**
     - the private key does not match the certificate;
     - the certificate is expired or not yet valid;
     - `domain` is not covered by the SAN;
     - the key is encrypted;
     - the PFX password is wrong or missing;
     - a file cannot be read.
   - **Warnings:** self-signed certificate (the backend accepts it), no intermediates, expires in less than 30 days.
   - **Normalisation:**
     - the leaf is the certificate that matches the private key;
     - the chain is rebuilt in leaf → intermediate order, so a fullchain in the wrong order still works, and unrelated certificates are dropped;
     - CRLF becomes LF;
     - the key is converted to PKCS#8 (PKCS#1 `RSA PRIVATE KEY` and `EC PRIVATE KEY`, with or without `EC PARAMETERS`, are accepted).

     RSA and ECDSA certificates are supported, and so are legacy (3DES/RC2) and password-less PFX files.
3. Skips the upload if the same certificate is already on the platform (idempotent reruns).
4. Asks for the RSA public key (`getPublicKey`, `sensitiveFieldName: "nexusCertificate"`) and encrypts the private key with **AES-CBC + RSA-OAEP**.
5. `createSaasCertificate` → `certificateId`. The `domain` field is mandatory but does not link the certificate.

An upload alone already leaves pending changes, so it publishes + enforces at the end. With `--no-enforce` it leaves them pending; the next `waf-assets apply` run publishes them together with the links (one publish for both).

### 3. `waf-assets apply`

```bash
waf-assets apply [--dry-run] [--no-enforce]
```

Links certificates that are **already on the platform** to asset domains, from `apply.yaml`. Each entry gives the domain and the certificate, either:
- by its **name in the portal** (the `name` used in `certificates.yaml`, or the name of a certificate uploaded by hand in the portal, for example `fullchain.pem_06-May-2026_20:24:34`); or
- by its `certificate_id`.

Certificate files and private keys are **not needed**, so whoever assigns certificates does not have to handle keys.

Before changing anything it prints a plan:

| Plan line | Meaning |
|-----------|---------|
| `LINK` | The domain gets this certificate. If another one was linked, the plan shows `replaces "<old>"`: the old certificate stays on the platform, unlinked. |
| `SKIP` | Already linked to that certificate. Nothing to do. |
| `ERROR` | Not sent to the API, with the reason. |

The plan checks each entry against the platform before anything is sent:
- the certificate exists;
- it is an uploaded (BYOC) certificate;
- its SAN covers the domain;
- it is not expired;
- the domain belongs to an asset;
- the entry has exactly one of `certificate` / `certificate_id`;
- no domain is listed twice.

`linkSaasCertificate` is therefore never called blind.

> **Why every link is checked first**: `linkSaasCertificate` with an unknown id fails with a generic back-end error **and** unlinks the domain from its current certificate in the draft. Publishing that draft would leave the domain without a certificate. See *Failures that leave residue* below.

`--dry-run` stops after the plan. Otherwise, one publish + enforce at the end, only if something was linked or pending. Same sequence as the portal:
1. `asyncPublishChanges`;
2. poll the `PublishPolicy` task until `Succeeded` (and `publishData.isValid`);
3. `enforcePolicy`;
4. poll the `EnforcePolicy` task.

`--no-enforce` leaves the changes pending for `waf-assets enforce`.

### Certificate names

- The `name` in `certificates.yaml` is the name the certificate gets in the portal (*Select Certificate* list), and the name `apply.yaml` uses to refer to it. Choose any name you like.
- Names are **unique on the platform**. Uploading a *different* certificate under a name that already exists is rejected by the backend (*"Custom object with name '…' already exist"*), and `waf-assets upload` explains why.
- Names are case-sensitive in `apply.yaml`. A wrong case gets a *did you mean …?* hint.
- Uploading the *same* certificate again is harmless: the tool detects it and skips it.

### Renewing a certificate

A renewed certificate is a new certificate, so it needs a **new name**:

1. Add it to `certificates.yaml` with a new name (for example `shop-2027` after `shop-2026`) and run `waf-assets upload --no-enforce`.
2. In `apply.yaml`, change `certificate:` to the new name. Run `waf-assets apply --dry-run`: the plan shows `LINK … (replaces "shop-2026")`.
3. Run `waf-assets apply`. One publish + enforce covers both the upload and the links.
4. The old certificate stays on the platform, unlinked. Delete it in the portal when you no longer need it.

### 4. `waf-assets enforce`

```bash
waf-assets enforce [--status] [--force]
```

- *(no flag)*: publishes only if there are draft changes, and enforces only if something is pending:
  - draft changes → publish, then enforce;
  - only "published, not enforced" → enforce only;
  - nothing pending → does nothing.
- `--status`: shows the draft count and the published-not-enforced count, and changes nothing.
- `--force`: enforces even if nothing is reported as pending. Useful when the portal shows *"Certificate issued. Enforce policy to proceed."*.

### Shared client: `src/waf_assets/api.py`

| Behaviour | Detail |
|-----------|--------|
| Token | Renewed 2 minutes before it expires (the JWT lasts 30 minutes). On HTTP 401, one re-login and retry. |
| Timeouts | 60 s per request. |
| Error detection | GraphQL errors arriving with HTTP 200, and non-JSON bodies (for example a gateway 502 HTML page), become a clear error. |
| Queries | Retried on network errors and 5xx. |
| Mutations | **Never** retried, because a retry could duplicate the change. |
| Publish in progress | While a publish is running with the same API key, some operations (for example `listSaasCertificates`) are rejected with *"current session is publishing"*. Every operation waits and retries (5 s × 12), mutations included, because the backend rejected the call before processing it. |
| Task polling | Never takes an error for "finished". |
| `publish_and_enforce` | Follows the portal order: `asyncPublishChanges` → wait for the `PublishPolicy` task (`Succeeded` and `isValid`) → `enforcePolicy` → wait for the `EnforcePolicy` task. |
| Failed-mutation check (`guarded_mutation`) | After a failed mutation, compares the number of draft changes before and after. If it grew, or cannot be checked, the run is marked *dirty*. |

### Failures that leave residue

The backend can return an error and **still** leave a change in the draft. One case was observed: `linkSaasCertificate` with an unknown id.

In that situation `deploy`, `upload` and `apply`:
- do **not** publish;
- discard the draft if it only contained this run's changes. Successful items from the same run are discarded too, but a rerun creates them again, because the commands are idempotent;
- leave the draft untouched if it already had other people's changes, and ask you to review it in the portal.

### Exit codes (all commands)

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

Defines the assets that `waf-assets deploy` will create.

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

- `profile` — name of the AppSecSaaS profile (not the UUID; the tool resolves it).
- `region` — e.g. `eu-west-1`.
- `name` — unique asset name.
- `domain` — one or more URLs (comma-separated string or YAML list), each `https://...`. Normalised (lowercase host, no trailing `/`).
- `owncertificate`:
  - `true` → BYOC mode (Bring Your Own Cert). The certificate must be uploaded later with `waf-assets upload` and linked with `waf-assets apply`. Sent as `saasCertificateType: "BYOC"`.
  - `false` → Check Point–managed certificate (auto-provisioned). Sent as `saasCertificateType: "CPManaged"`.
- `upstream` — backend URL the WAF forwards traffic to.
- `host` *(optional)* — Host header value sent to the upstream. Useful when the upstream LB does virtual-host routing on a different hostname than the public domain (e.g. AWS ELB routing on the internal hostname). When set, `waf-assets deploy` applies it via `updateWebApplicationProxySetting` after the asset is created.

### 3. `certificates.yaml` (upload)

```yaml
configuration:
  profile: "<profile_name>"
  region: "<region>"

certificates:
  - name: "<certificate_name>"          # name shown in the portal; UNIQUE on the platform
    domain: "<existing_asset_domain>"   # required by the API, covered by the SAN; does not link
    cert_pem: "<path_to_fullchain_pem>" # PEM: leaf + intermediates
    cert_key: "<path_to_privkey_pem>"   # PEM: no passphrase
  - name: "<certificate_name>"
    domain: "<existing_asset_domain>"
    cert_pfx: "<path_to_pfx>"           # or PFX
    pfx_password_env: "<ENV_VAR>"       # env var holding the PFX password (e.g. in .env)
```

### 4. `apply.yaml` (apply)

```yaml
configuration:
  profile: "<profile_name>"
  region: "<region>"

apply:
  - domain: "<asset_domain>"            # hostname, not a URL
    certificate: "<name_in_the_portal>" # case-sensitive
  - domain: "<asset_domain>"
    certificate_id: "<uuid>"            # or its certificateId
```

> The single-file format (an `apply:` section inside `certificates.yaml`, or the old `urls:` list) is no longer accepted. `waf-assets upload` stops with a message explaining how to move it.

---

## Recommended execution order

1. Create the assets:
   ```bash
   waf-assets deploy --dry-run   # review the plan
   waf-assets deploy
   ```
2. Upload the certificates, then link them to the domains, with a single publish + enforce at the end:
   ```bash
   waf-assets upload --no-enforce
   waf-assets apply --dry-run    # review the plan
   waf-assets apply
   ```
3. *(Only if the portal still shows pending changes — usually not needed)* Force a publish + enforce:
   ```bash
   waf-assets enforce
   ```

If every asset is `owncertificate: false` (managed by the WAF), only step 1 is needed.

Each run produces a timestamped log in the current directory:

- `YYYY-MM-DD-HH-MM_deploy-assets_output.log`
- `YYYY-MM-DD-HH-MM_upload-certificates_output.log`
- `YYYY-MM-DD-HH-MM_apply-certificates_output.log`
- `YYYY-MM-DD-HH-MM_enforce_output.log`

---

## Tests

```bash
uv sync          # once: creates .venv with the dev dependencies (pytest)
uv run pytest
```

The tests run offline, with no tenant needed. The API is mocked with `httpx.MockTransport` and the certificates come from a throwaway PKI generated on the fly:
- `tests/test_api.py`: the API client:
  - 401, 5xx, timeouts, GraphQL errors, publish in progress;
  - task polling;
  - publish/enforce decisions;
  - failed-mutation residue;
  - `.env` loading.
- `tests/test_certs.py`: certificate loading and validation (RSA, EC, PKCS#1, CRLF, reordered chains, modern/legacy/password-less PFX, expired certificates), and the hybrid encryption, which the test decrypts back.
- `tests/test_deploy.py`: YAML validation, URL normalisation and the deploy plan.
- `tests/test_apply_plan.py`: the apply plan (lookup by portal name or id, SAN, expiry, CPManaged, duplicates, unknown domains) and `certificates.yaml` validation.
- `tests/test_commands.py`: end-to-end runs of each command against the mock API.

[tests/TEST-PLAN.md](tests/TEST-PLAN.md) lists every case, including the live ones run against a real tenant.

---

## Large-load optimization

The `deploy`, `upload` and `apply` commands run `publish_and_enforce` **only once at the end of the loop**, not per element. This drastically reduces total runtime when processing tens or hundreds of assets/certificates, because the `publish + enforce + wait_for_task` flow can take from 30 seconds to several minutes per iteration. They also:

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
