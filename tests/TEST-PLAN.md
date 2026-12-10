# Test plan

Two levels:

- **Offline** (`deno test -A tests/`, no tenant). These run on every change: a mock of the auth + GraphQL API, a throwaway PKI generated with `openssl`, and pure functions.
- **Live**: run against a real WAF SaaS tenant (Dec 2026) with throwaway `qa-*` assets, a Let's Encrypt wildcard certificate (`*.qa.example.net`) and a CPManaged asset. All resources were deleted at the end.

Legend: ✅ favourable path · ❌ unfavourable path (the expected result is a controlled error) · Result = what was observed.

---

## 1. Offline: `tests/api_test.ts` (WafClient vs mock API)

| # | Case | Type | Expected | Result |
|---|------|------|----------|--------|
| A1 | Query returns data; second call reuses the token | ✅ | data, 1 login | pass |
| A2 | GraphQL error with HTTP 200 | ❌ | `WafApiError` with `extensions.code`, not retried | pass |
| A3 | Gateway 502 with HTML body on a query | ❌ | retried, then a clear error (no JSON crash) | pass |
| A4 | 503 then OK on a query | ✅ | succeeds after a retry | pass |
| A5 | 502 on a mutation | ❌ | **not** retried (1 call) | pass |
| A6 | "current session is publishing" ×3, then OK, on a mutation | ✅ | waits and retries, succeeds | pass |
| A7 | "current session is publishing" forever | ❌ | error after `busyRetries` | pass |
| A8 | Non-JSON body with 200 | ❌ | "non-JSON" error | pass |
| A9 | 401 once (mutation) | ✅ | re-login + 1 retry | pass |
| A10 | Persistent 401 | ❌ | error after one re-login | pass |
| A11 | Token close to expiry | ✅ | renewed before the call | pass |
| A12 | Request timeout | ❌ | retried for queries, then error | pass |
| A13 | Login 403 | ❌ | clear error | pass |
| A14 | `waitForTask`: transient polling errors | ✅ | keeps polling, returns the final task | pass |
| A15 | `waitForTask`: persistent polling errors | ❌ | gives up after N consecutive errors (never "done") | pass |
| A16 | `waitForTask`: task never ends | ❌ | timeout error | pass |
| A17 | `publishAndEnforce`: nothing pending | ✅ | no publish, no enforce | pass |
| A18 | draft changes | ✅ | publish → wait → enforce → wait | pass |
| A19 | only published-not-enforced | ✅ | enforce only | pass |
| A20 | `force` with nothing pending | ✅ | enforce only | pass |
| A21 | PublishPolicy task `Failed` | ❌ | `ok:false`, no enforce | pass |
| A22 | publish `isValid:false` | ❌ | `ok:false`, no enforce | pass |
| A23 | EnforcePolicy task `Failed` | ❌ | `ok:false, published:true` | pass |
| A24 | pending state unreadable | ❌ | `ok:false`, nothing done | pass |
| A25 | `resolveProfile`: region mismatch / unknown profile | ✅/❌ | real region + warning / `ConfigError` | pass |
| A26 | `listWebAssets` with more than 100 assets | ✅ | paginated, all returned | pass |
| A27 | `guardedMutation`: success (also `void`) | ✅ | not dirty | pass |
| A28 | failure that grows the draft | ❌ | `dirty`, error rethrown | pass |
| A29 | clean failure (draft unchanged) | ❌ | not dirty | pass |
| A30 | draft count unreadable | ❌ | `dirty` (fail safe) | pass |

## 2. Offline: `tests/certs_test.ts` (certificate material)

| # | Case | Type | Result |
|---|------|------|--------|
| C1 | RSA PEM leaf + intermediate | ✅ | pass |
| C2 | EC key in traditional format (`EC PARAMETERS` + `EC PRIVATE KEY`) | ✅ | pass |
| C3 | CRLF line endings | ✅ normalised | pass |
| C4 | PKCS#1 key | ✅ converted to PKCS#8 | pass |
| C5 | Reversed chain / unrelated extra certificate | ✅ rebuilt / dropped, with a warning | pass |
| C6 | PFX: modern, legacy (`-legacy`), no password | ✅ | pass |
| C7 | Self-signed, leaf only, expires in < 30 days | ✅ with warnings | pass |
| C8 | Key does not match the certificate | ❌ rejected | pass |
| C9 | Expired certificate | ❌ rejected | pass |
| C10 | Wrong PFX password / missing env var | ❌ rejected | pass |
| C11 | Encrypted private key | ❌ rejected | pass |
| C12 | `certCovers`: exact name, single-label wildcard (not deeper), case-insensitive | ✅/❌ | pass |
| C13 | Display name = YAML `name` (PEM and PFX); empty name rejected | ✅/❌ | pass |

## 3. Offline: `tests/deploy_validation_test.ts`

| # | Case | Type | Result |
|---|------|------|--------|
| V1 | `normalizeUrl`: lowercase host, trailing `/`, http/https only, no credentials/query/fragment | ✅/❌ | pass |
| V2 | `validateAssets`: 11 invalid kinds (missing name/domain/upstream, bad URL, `owncertificate: "yes"`, bad host, duplicate name, duplicate URL, …) | ❌ | each reported, valid entries kept |
| V3 | `domain` as a comma string or a YAML list | ✅ | pass |
| V4 | `buildPlan`: create / skip / drift warning / Host update / URL conflict with another asset | ✅/❌ | pass |

## 3b. Offline: `tests/apply_plan_test.ts` (apply plan + certificates.yaml)

| # | Case | Type | Result |
|---|------|------|--------|
| P1 | Link by portal name; the plan reports which certificate it replaces | ✅ | pass |
| P2 | Link by `certificate_id`; domain normalised (case, trailing dot) | ✅ | pass |
| P3 | Already linked → SKIP | ✅ | pass |
| P4 | Certificate uploaded from the portal, found by its portal name (`fullchain.pem_06-May-…`) | ✅ | pass |
| P5 | 14 unfavourable cases, each an error that is never sent to the API: missing domain, URL instead of hostname, invalid hostname, neither or both of `certificate` / `certificate_id`, domain that is not an asset, unknown name, wrong case (*did you mean*), unknown id, two certificates with the same name, CPManaged certificate, SAN not covering the domain, wildcard two labels deep, not ISSUED | ❌ | pass |
| P6 | Same domain twice: the second is an error, the rest unaffected | ❌ | pass |
| P7 | Without the asset list the domain check is skipped; `apply:` not a list | ✅/❌ | pass |
| P8 | `certificates.yaml`: valid; old format (`apply:` / `urls:`), empty list, duplicate names → ConfigError | ✅/❌ | pass |

**Offline total: 58/58 pass.**

---

## 4. Live: configuration and usage errors (all scripts)

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-F1 | Malformed YAML | exit 2, clear message, no API call | ✅ |
| L-F2 | Unknown profile name | exit 2 | ✅ |
| L-F3 | `configuration.profile` missing | exit 2 | ✅ |
| L-F4 | Unknown flag (deploy / enforce / upload) | exit 2 + usage | ✅ |
| L-F5 | `.env` variables missing | exit 2, names only (no values) | ✅ |
| L-F6 | YAML file missing | exit 2 | ✅ |
| L-F7 | Invalid upload mode | exit 2 + usage | ✅ |
| L-F8 | Empty, blank or missing asset names | rejected locally; exit 2 if no valid asset remains | ✅ |

## 5. Live: `deploy-assets-checkpoint-waf-saas.ts`

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-D1 | `--dry-run` with 4 valid, 4 invalid and 1 conflicting entry, plus a YAML region ≠ profile region | plan printed, region warning, nothing changed, exit 1 | ✅ |
| L-D2 | Execute the same file: 3 BYOC (one with 2 URLs, one with Host) + 1 CPManaged | 4 created, Host set, **one** publish + enforce, invalid entries reported, exit 1 | ✅ ~58 s |
| L-D3 | Rerun with only the valid entries | all `EXISTS`, nothing pending, no publish/enforce, exit 0 | ✅ |
| L-D4 | Change the Host of an asset that has one (update path), and add a Host to one without (add path) | proxy settings updated in place | ✅ verified in tenant |
| L-D6 | Different upstream on an existing asset | warning only, upstream **not** changed | ✅ |
| L-D9 | `--no-enforce`, then `enforce --status`, then `enforce` | draft left pending (2) → status shows it → published + enforced | ✅ |
| L-D10 | Run with a pre-existing draft | warning; the draft is published with ours | ✅ |
| L-D5 | URL already owned by another asset | `CONFLICT`, not created, exit 1, no publish | ✅ |
| L-D7 | Asset name equal to a practice name and to a profile name | accepted by the platform (`validateName` is per object type) | ✅ documented |
| L-D11 | `newAssetByWizard` / Host header wrapped in `guardedMutation` on the success path | not flagged dirty, published normally | ✅ |
| L-D12 | CPManaged asset after creation | certificate `PENDING_VALIDATION`, `validationRecord: null` (> 1 h); DNS validation is done in the portal, outside these scripts | ✅ documented |

## 6. Live: `enforce-checkpoint-wafsaas.ts`

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-E1 | Nothing pending | "nothing pending", no enforce, exit 0 | ✅ |
| L-E2 | `--status` | counts only, no change | ✅ |
| L-E3 | `--force` with nothing pending | enforce only, exit 0 | ✅ |
| L-E4 | Only published-not-enforced (published through the lib without enforce) | enforce only (no new publish), then 0/0 | ✅ |
| L-E5 | Draft changes | publish → enforce, then 0/0 | ✅ ~23 s |

## 7. Live: certificate upload + apply (single script, before the split — see section 9 for the split scripts)

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-U1 | `upload --no-enforce` (wildcard PEM) | uploaded, left pending | ✅ |
| L-U2 | `apply --no-enforce` to 4 domains (one of them on a 2-URL asset), then `enforce` | 4 links, one enforce | ✅ |
| L-U3 | Rerun `all` | upload and 4 applies `SKIPPED`, no publish/enforce, exit 0 | ✅ |
| L-U4 | Apply to a domain that is not an asset | `Domain … not found`, exit 1 | ✅ |
| L-U4b | Apply with a certificate name not defined in `certificates:` | rejected locally | ✅ |
| L-U4c | Apply a certificate that does not cover the domain | rejected locally | ✅ |
| L-U5 | Apply with an unknown `certificate_id` | **rejected before calling the API** (it must be a BYOC certificate that covers the domain) | ✅ |
| L-U6a | Same, with the pre-check bypassed, no pre-existing draft | backend error **and** the domain is unlinked in the draft → detected (draft 0→1), no publish, draft discarded, link intact | ✅ |
| L-U6b | Same, with a pre-existing draft | detected (1→2), no publish, draft **not** discarded, warning | ✅ |
| L-U7 | TLS with SNI against the WAF CNAME (`getDeployment`) of 3 domains | serves the uploaded wildcard certificate (Let's Encrypt chain) | ✅ |
| L-U8 | Upload with `name: "x"` (PEM files with other names) | the portal shows the certificate as `x`, with no date; linked to the domain, which replaces the previous certificate (left unlinked) | ✅ |
| L-U9 | Run the same upload + apply again | upload and apply `SKIPPED`, no API call, no publish | ✅ |
| L-U10 | Force a second real `createSaasCertificate` with the same certificate and name | backend: *"This certificate is already assigned to … No new certificate was added."*; draft untouched | ✅ |
| L-U11 | A **different** certificate under an existing name | backend: *"Custom object with name 'x' already exist"* → script explains that names must be unique and that renewals need a new name; exit 1 | ✅ |

## 9. Live: split scripts (`upload-certificates-…` + `apply-certificates-…`)

Two new BYOC assets (`a.qa`, `b.qa`) and two Let's Encrypt wildcards `*.qa.example.net`: the first one, and a "renewal" with a new key.

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-S1 | `certificates.yaml` in the old format (with `apply:`) | exit 2, message saying to move the entries to `apply.yaml` | ✅ |
| L-S1b | Unknown flag for apply / `apply.yaml` missing | exit 2 | ✅ |
| L-S2 | `upload --no-enforce` | uploaded under its YAML name, 2 draft changes left | ✅ |
| L-S3 | `apply --dry-run` (2 domains by name) | plan: 2 × LINK, nothing changed | ✅ |
| L-S4 | `apply` | 2 links, **one** publish + enforce that also includes the pending upload; 0/0 after | ✅ |
| L-S5 | Rerun upload and apply | upload SKIPPED; apply 2 × SKIP; no publish | ✅ |
| L-S6 | apply with errors (execute mode): unknown name, wrong case, duplicate domain, certificate not covering the domain, non-asset domain, URL, both/neither of `certificate` / `certificate_id` | every one reported in the plan, nothing sent, no publish, exit 1, draft 0 | ✅ |
| L-S6b | Unknown `certificate_id` on a real asset; CPManaged certificate by id; certificate **uploaded by hand in the portal**, referenced by its portal name (one domain it does not cover, one already linked) | no certificate with that id / CPManaged refused / found by portal name: "does not cover" and SKIP | ✅ |
| L-S7a | Renewal: new certificate uploaded under the **same** name | refused; message explains that names are unique and a renewal needs a new name | ✅ |
| L-S7b | Renewal: new name, `--no-enforce` | uploaded | ✅ |
| L-S7c | `apply.yaml` pointed to the new name, `--dry-run` | 2 × `LINK … (replaces "qa-wild")` | ✅ |
| L-S7d | `apply` | linked, one publish + enforce for upload and links | ✅ |
| L-S8 | TLS with SNI on both WAF endpoints after `getDeployment` goes from `UPDATING` to `READY` | serves the **renewed** certificate (serial matches the new file) | ✅ |

## 8. Live: concurrency

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-C1 | Second client during a publish: `sessionStatus`, `getWafAssets` | not blocked | ✅ |
| L-C2 | Second client during a publish: `listSaasCertificates` | blocked by "current session is publishing" → waits (2 × 5 s) and succeeds | ✅ |

## 10. Python port (`python/`)

Offline: `cd python && uv run pytest` — 119 tests. They mirror sections 1–3b, plus end-to-end runs of each command against a mock API and parity cases for `normalize_url`, which the Deno WHATWG parser gives the same outputs for.

Live, against the same tenant, with `waf-assets` (Dec 2026). Test domains `pyqa-*.example.net` and self-signed certificates: one PEM RSA, and one renewal as a **legacy 3DES PFX** with an EC key.

| # | Case | Expected | Result |
|---|------|----------|--------|
| L-P1 | `deploy --dry-run` and `apply --dry-run` on the same YAML as the Deno scripts | output **identical** to the Deno version (diffed) | ✅ |
| L-P2 | `deploy`: CPManaged + BYOC with `host`, one invalid entry, one URL owned by another asset | 2 created + Host set, INVALID and CONFLICT reported, one publish + enforce, exit 1 | ✅ |
| L-P3 | `deploy` rerun; then `host` changed; then rerun | EXISTS, no publish / `HOST` update + publish / EXISTS | ✅ |
| L-P4 | `upload --no-enforce` (PEM + legacy PFX with password from env), then rerun | both uploaded under their YAML names, then SKIPPED | ✅ |
| L-P5 | Different certificate uploaded under an existing name | explained "names must be unique" error, draft untouched, exit 1 | ✅ |
| L-P6 | `apply`: 1 valid entry plus SAN not covering, URL, duplicate domain, non-asset domain | 1 LINK + 4 ERROR; one publish + enforce that also includes the pending upload; rerun → SKIP | ✅ |
| L-P7 | Renewal: `apply` to the PFX certificate | `LINK … (replaces "pyqa-cert-1")`; TLS with SNI serves the new serial once `READY` | ✅ |
| L-P8 | `guarded_mutation` + `finish_run` with a link to an unknown `certificateId` | draft grows 0 → 1, run marked dirty, not published, discarded; domain still on its certificate | ✅ |
| L-P9 | `enforce` with nothing pending; `enforce --status` | "nothing pending", exit 0 | ✅ |

Observed during these runs: `listSaasCertificates` answered HTTP 504 `GATEWAY_TIMEOUT` right after an enforce. The query retries absorbed it. `getDeployment.recordValue` can be an IP list (`a.b.c.d|e.f.g.h`) instead of a CNAME.

---

## Findings that changed the code

1. **`linkSaasCertificate` with an unknown `certificateId`** returns a generic back-end error **and** unlinks the domain from its current certificate in the draft. A later publish in the same run would have left the domain without a certificate. Two fixes:
   - `certificate_id` is checked against `listSaasCertificates` first;
   - `guardedMutation` stops any run where a failed mutation left residue.
2. **"current session is publishing"**: some operations are rejected while a publish with the same API key is running. These rejections are now retried, mutations included.
3. **`validateName`** only checks names among assets.
4. **`listSaasCertificates`** must be given `region`: with the `domain` filter alone, wildcard certificates are not returned.
5. **Certificate names are unique on the platform.** Since the YAML `name` became the name shown in the portal, renewing under the same name fails. This is documented, and the script's error message says to use a new name.
6. **An expired certificate keeps the status `ISSUED`** in `listSaasCertificates`. The apply plan therefore checks `expirationDate`.
