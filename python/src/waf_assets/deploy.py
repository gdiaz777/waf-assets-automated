"""``waf-assets deploy``: creates Web Application assets from assets.yaml.

Flow:
  1. Validate the whole YAML locally (names, URLs, upstream, flags,
     duplicates inside the file).
  2. Read every asset of the tenant (paginated) and build a plan:
       create       -> asset does not exist
       skip         -> exists (differences in URLs/upstream are reported,
                       never changed)
       host-update  -> exists but its Host header differs from the YAML
       conflict     -> one of its URLs already belongs to another asset
  3. Execute the plan; one failing asset does not stop the batch.
  4. A single publish + enforce at the end, only if something is pending.

Exit code: 0 all OK, 1 at least one asset / publish / enforce failed,
2 bad usage or configuration.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .api import (
    Logger,
    Profile,
    WafApiError,
    WafClient,
    WebAsset,
    credentials_from_env,
    load_yaml_file,
    read_profile_config,
    run_log_path,
)

# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


@dataclass
class DesiredAsset:
    name: str
    urls: list[str]          # normalised
    own_certificate: bool    # True -> BYOC, False -> CPManaged
    upstream: str            # normalised
    host: str | None = None  # optional Host header rewrite


@dataclass
class PlanAction:
    kind: str  # "create" | "skip" | "host-update" | "conflict"
    asset: DesiredAsset
    existing: WebAsset | None = None
    notes: list[str] = field(default_factory=list)
    reason: str = ""


# ---------------------------------------------------------------------------
# Validation (pure, unit-tested)
# ---------------------------------------------------------------------------

_DEFAULT_PORTS = {"http": 80, "https": 443}
# Host after IDNA: labels of letters, digits, "-" and "_" (the WHATWG parser
# used by the Deno version accepts "_"). IPv6 literals are handled apart.
_URL_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?$")


def _remove_dot_segments(path: str) -> str:
    """Resolves "." and ".." path segments as the WHATWG URL parser does."""
    out: list[str] = []
    segs = path.split("/")[1:] if path.startswith("/") else path.split("/")
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        low = seg.lower()
        if low in (".", "%2e"):
            if last:
                out.append("")
        elif low in ("..", ".%2e", "%2e.", "%2e%2e"):
            if out:
                out.pop()
            if last:
                out.append("")
        else:
            out.append(seg)
    return "/" + "/".join(out)


def normalize_url(raw: str, what: str) -> str:
    """Normalises an asset/upstream URL like the WHATWG URL parser used by the
    Deno version: http(s) only, lower-case (punycode) host, default port
    dropped, "." / ".." path segments resolved, no credentials / query /
    fragment (an empty "?" or "#" is ignored), no trailing "/"."""
    s = raw.strip()
    invalid = ValueError(f'{what} "{raw}" is not a valid URL (expected https://host[:port][/path])')
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):[/\\]*", s)
    if not m:
        raise invalid
    scheme = m.group(1).lower()
    if scheme not in ("http", "https"):
        raise ValueError(f'{what} "{raw}": scheme must be http or https')
    # Special schemes: any number of slashes (or none) before the host.
    rest = s[m.end():].replace("\\", "/")
    try:
        u = urlsplit(f"{scheme}://{rest}")
        port = u.port
    except ValueError:
        raise invalid from None
    if not u.netloc or not u.hostname:
        raise ValueError(f'{what} "{raw}": missing host')
    if u.username is not None or u.password is not None:
        raise ValueError(f'{what} "{raw}": credentials in the URL are not allowed')
    if u.query or u.fragment:
        raise ValueError(f'{what} "{raw}": query string / fragment not allowed')
    host = u.hostname.lower()
    if ":" in host:  # IPv6 literal
        if not re.match(r"^[0-9a-f:.]+$", host):
            raise invalid
        host = f"[{host}]"
    else:
        if not host.isascii():
            try:
                host = host.encode("idna").decode("ascii").lower()
            except UnicodeError:
                raise invalid from None
        if not _URL_HOST_RE.match(host):
            raise invalid
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        host = f"{host}:{port}"
    path = _remove_dot_segments(u.path) if u.path else "/"
    path = "" if path == "/" else path.rstrip("/")
    return f"{scheme}://{host}{path}"


_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(:\d{1,5})?$"
)


def validate_assets(raw: Any) -> tuple[list[DesiredAsset], list[str]]:
    """Validates the ``assets:`` list. Returns the valid assets and one error
    per invalid entry (invalid entries are skipped, the rest can still run)."""
    errors: list[str] = []
    assets: list[DesiredAsset] = []
    if not isinstance(raw, list) or not raw:
        return assets, ["assets: must be a non-empty list"]
    seen_names: dict[str, int] = {}
    seen_urls: dict[str, str] = {}

    for i, entry in enumerate(raw):
        where = f"assets[{i}]" + (f" ({entry['name']})" if isinstance(entry, dict) and entry.get("name") else "")
        if not isinstance(entry, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        errs: list[str] = []
        name = entry["name"].strip() if isinstance(entry.get("name"), str) else ""
        if not name:
            errs.append("name is required")

        d = entry.get("domain")
        raw_urls: list[Any] = [s.strip() for s in d.split(",") if s.strip()] if isinstance(d, str) else (d if isinstance(d, list) else [])
        if not raw_urls:
            errs.append("domain is required (string with comma-separated URLs, or a list)")
        urls: list[str] = []
        for r in raw_urls:
            if not isinstance(r, str):
                errs.append(f"domain entry {json.dumps(r, default=str)} is not a string")
                continue
            try:
                urls.append(normalize_url(r, "domain"))
            except ValueError as e:
                errs.append(str(e))
        urls = list(dict.fromkeys(urls))

        own = entry.get("owncertificate")
        if not isinstance(own, bool):
            errs.append(f"owncertificate must be true (BYOC) or false (CPManaged), got {json.dumps(own, default=str)}")

        upstream = ""
        up = entry.get("upstream")
        if not isinstance(up, str) or not up.strip():
            errs.append("upstream is required")
        else:
            try:
                upstream = normalize_url(up, "upstream")
            except ValueError as e:
                errs.append(str(e))

        host: str | None = None
        h = entry.get("host")
        if h is not None and h != "":
            if not isinstance(h, str) or not _HOST_RE.match(h.strip()):
                errs.append(f'host "{h}" must be a hostname[:port], without scheme or path')
            else:
                host = h.strip()

        # Duplicates inside the YAML.
        if name:
            if name in seen_names:
                errs.append(f"duplicate name (also assets[{seen_names[name]}])")
            else:
                seen_names[name] = i
        for u in urls:
            owner = seen_urls.get(u.lower())
            if owner is not None and owner != name:
                errs.append(f'URL {u} is also used by asset "{owner}" in this file')
            else:
                seen_urls[u.lower()] = name

        if errs:
            errors.append(f"{where}: {'; '.join(errs)}")
        else:
            assets.append(DesiredAsset(name, urls, bool(own), upstream, host))
    return assets, errors


def current_host(a: WebAsset) -> str | None:
    """Current Host header rewrite of an asset, if any."""
    enabled = next((p for p in a.proxy_setting if p.key == "isSetHeader"), None)
    header = next((p for p in a.proxy_setting if p.key == "setHeader" and re.match(r"^host:", p.value, re.I)), None)
    if enabled and enabled.value == "true" and header:
        return re.sub(r"^host:\s*", "", header.value, flags=re.I)
    return None


def _norm_or_none(u: str) -> str | None:
    try:
        return normalize_url(u, "url")
    except ValueError:
        return None


def build_plan(desired: list[DesiredAsset], existing: list[WebAsset]) -> list[PlanAction]:
    """Compares the desired assets with the tenant and decides what to do."""
    by_name = {a.name: a for a in existing}
    url_owner: dict[str, str] = {}
    for a in existing:
        for u in a.urls:
            n = _norm_or_none(u)
            if n:
                url_owner[n.lower()] = a.name

    plan: list[PlanAction] = []
    for asset in desired:
        ex = by_name.get(asset.name)
        if ex:
            notes: list[str] = []
            ex_urls = {(_norm_or_none(u) or u).lower() for u in ex.urls}
            missing = [u for u in asset.urls if u.lower() not in ex_urls]
            if missing:
                notes.append(f"URLs in the YAML but not in the asset (not changed): {', '.join(missing)}")
            if ex.upstream and asset.upstream and (_norm_or_none(ex.upstream) or ex.upstream) != asset.upstream:
                notes.append(f"upstream differs: tenant {ex.upstream}, YAML {asset.upstream} (not changed)")
            if ex.asset_type and ex.asset_type != "WebApplication":
                notes.append(f"existing asset is of type {ex.asset_type}")
            kind = "host-update" if asset.host and current_host(ex) != asset.host else "skip"
            plan.append(PlanAction(kind, asset, existing=ex, notes=notes))
            continue
        owner = next(((u, url_owner[u.lower()]) for u in asset.urls if u.lower() in url_owner), None)
        if owner:
            plan.append(PlanAction("conflict", asset, reason=f'URL {owner[0]} already belongs to asset "{owner[1]}"'))
        else:
            plan.append(PlanAction("create", asset))
    return plan


# ---------------------------------------------------------------------------
# API calls specific to assets
# ---------------------------------------------------------------------------

_Q_VALIDATE_NAME = "query validateName($name: String!, $type: ObjectType!) {\n  validateName(name: $name, type: $type)\n}\n"
_M_WIZARD = "mutation newAssetByWizard($assetType: AssetType!, $assetInput: wizardAssetInput!, $profileInput: wizardProfileInput!, $zoneInput: wizardZoneInput, $parameterInput: wizardParameterInput, $practiceInput: [wizardPracticeInput], $reportTriggerInput: wizardReportTriggerInput) {\n  newAssetByWizard(\n    assetType: $assetType\n    assetInput: $assetInput\n    profileInput: $profileInput\n    zoneInput: $zoneInput\n    parameterInput: $parameterInput\n    practiceInput: $practiceInput\n    reportTriggerInput: $reportTriggerInput\n  ) {\n    id\n    name\n  }\n}\n"
_M_PROXY = "mutation updateWebApplicationProxySetting($id: ID!, $addProxySettingItems: [WebApplicationProxySettingItemsInput], $removeProxySettingItems: [ID], $updateProxySettingItems: [WebApplicationProxySettingItemsUpdateInput]) {\n  updateWebApplicationProxySetting(\n    id: $id\n    addProxySettingItems: $addProxySettingItems\n    removeProxySettingItems: $removeProxySettingItems\n    updateProxySettingItems: $updateProxySettingItems\n  )\n}\n"


def validate_name(client: WafClient, name: str) -> bool:
    """Name-uniqueness pre-flight (the portal calls it before the wizard)."""
    data = client.gql("validateName", _Q_VALIDATE_NAME, {"name": name, "type": "Asset"})
    return (data or {}).get("validateName") is True


def wizard_variables(a: DesiredAsset, profile: Profile) -> dict:
    """Body of newAssetByWizard, verified against HAR captures of the portal
    wizard:
      - profileInput.region must be the profile's REAL region (a mismatch
        silently breaks CPManaged certificate validation).
      - profileInput.id/name must be the existing profile; empty values make
        the portal create a throwaway profile.
      - deployCertificateManually follows own_certificate (hardcoding true
        makes CPManaged assets show up as "My certificates").
      - No AIGuard block; APIProtection has exactly 3 modes."""
    return {
        "assetType": "WebApplication",
        "assetInput": {
            "name": a.name,
            "URLs": a.urls,
            "tags": [],
            "stage": "Staging",
            "uriPromptPairs": [],
            "expectedPrompts": "wide",
            "expectedUsers": "all",
            "applicationDescription": "",
            "llmModel": "",
            "sourceIdentifiers": [{"sourceIdentifier": "XForwardedFor", "values": []}],
            "deployCertificateManually": a.own_certificate,
            "state": "Active",
            "upstreamURL": a.upstream,
        },
        "profileInput": {
            "name": profile.name,
            "id": profile.id,
            "profileType": "AppSecSaaS",
            "region": profile.region,
            "saasCertificateType": "BYOC" if a.own_certificate else "CPManaged",
            "isWildcard": False,
            "managedByNginx": False,
            "profileManagedBy": None,
        },
        "zoneInput": {},
        "parameterInput": {"numOfSources": 3, "sourcesIdentifiers": []},
        "practiceInput": [
            {
                "practiceType": "WebApplication",
                "modes": [
                    {"mode": "Learn", "subPractice": ""},
                    {"mode": "AccordingToPractice", "subPractice": "WebAttacks"},
                    {"mode": "AccordingToPractice", "subPractice": "IPS"},
                ],
            },
            {
                "practiceType": "APIProtection",
                "modes": [
                    {"mode": "Disabled", "subPractice": ""},
                    {"mode": "Disabled", "subPractice": "APIDiscovery"},
                    {"mode": "Disabled", "subPractice": "SchemaValidation"},
                ],
            },
        ],
        "reportTriggerInput": {},
    }


def new_asset_by_wizard(client: WafClient, a: DesiredAsset, profile: Profile) -> str:
    data = client.gql("newAssetByWizard", _M_WIZARD, wizard_variables(a, profile))
    asset_id = ((data or {}).get("newAssetByWizard") or {}).get("id")
    if not asset_id:
        raise WafApiError("newAssetByWizard returned no asset id")
    return asset_id


def host_header_items(proxy_setting: list, host: str) -> tuple[list[dict], list[dict]]:
    """(add, update) proxy items for a Host header rewrite. The portal stores
    it as two items: isSetHeader=true and setHeader="Host:<value>"."""
    add: list[dict] = []
    update: list[dict] = []
    is_set = next((p for p in proxy_setting if p.key == "isSetHeader"), None)
    header = next((p for p in proxy_setting if p.key == "setHeader" and re.match(r"^host:", p.value, re.I)), None)
    if is_set is None:
        add.append({"key": "isSetHeader", "value": "true"})
    elif is_set.value != "true":
        update.append({"id": is_set.id, "key": "isSetHeader", "value": "true"})
    if header is None:
        add.append({"key": "setHeader", "value": f"Host:{host}"})
    else:
        update.append({"id": header.id, "key": "setHeader", "value": f"Host:{host}"})
    return add, update


def set_host_header(client: WafClient, asset_id: str, proxy_setting: list, host: str) -> None:
    add, update = host_header_items(proxy_setting, host)
    data = client.gql("updateWebApplicationProxySetting", _M_PROXY, {
        "id": asset_id, "addProxySettingItems": add, "updateProxySettingItems": update, "removeProxySettingItems": [],
    })
    if (data or {}).get("updateWebApplicationProxySetting") is False:
        raise WafApiError("updateWebApplicationProxySetting returned false")


# ---------------------------------------------------------------------------
# Command
# ---------------------------------------------------------------------------


def describe(p: PlanAction) -> str:
    a = p.asset
    cert = "BYOC" if a.own_certificate else "CPManaged"
    if p.kind == "create":
        host = f" (Host: {a.host})" if a.host else ""
        return f"CREATE    {a.name} [{cert}] {', '.join(a.urls)} → {a.upstream}{host}"
    if p.kind == "skip":
        return f"EXISTS    {a.name} ({p.existing.id}) — skipped"  # type: ignore[union-attr]
    if p.kind == "host-update":
        return f"HOST      {a.name} ({p.existing.id}) — Host header {current_host(p.existing) or '(none)'} → {a.host}"  # type: ignore[union-attr,arg-type]
    return f"CONFLICT  {a.name} — {p.reason}"


def run(*, dry_run: bool, no_enforce: bool, config_path: str = "assets.yaml", client: WafClient | None = None) -> int:
    log = client.log if client else Logger(None if dry_run else run_log_path("deploy-assets"))

    # 1. Local validation — before touching the API.
    config = load_yaml_file(config_path)
    profile_name, yaml_region = read_profile_config(config, config_path)
    assets, validation_errors = validate_assets(config.get("assets"))
    for e in validation_errors:
        log.error(f"INVALID {e}")
    if not assets:
        log.error("No valid assets to process.")
        return 2 if validation_errors else 0

    # 2. Tenant state + plan.
    client = client or WafClient(credentials_from_env(), logger=log)
    profile = client.resolve_profile(profile_name, yaml_region)
    plan = build_plan(assets, client.list_web_assets())

    log.info(f"Plan ({'dry run' if dry_run else 'execute'}):")
    for p in plan:
        log.info(f"  {describe(p)}")
        for n in p.notes:
            log.warn(f"    {p.asset.name}: {n}")
    failures = list(validation_errors)
    failures += [f"{p.asset.name}: {p.reason}" for p in plan if p.kind == "conflict"]
    count = lambda k: sum(1 for p in plan if p.kind == k)
    if dry_run:
        log.info(f"Dry run: {count('create')} to create, {count('host-update')} Host updates, {len(failures)} problem(s). Nothing changed.")
        return 1 if failures else 0

    # Changes already pending (someone in the portal, or a previous failed
    # run) would be published together with ours: report it, and never
    # auto-discard them.
    before = client.pending_state()
    if before.draft_changes > 0:
        log.warn(f"The tenant already has {before.draft_changes} unpublished change(s) not made by this run — they will be published too, and will not be discarded if the publish fails.")

    # 3. Execute.
    created = host_updated = 0
    for p in plan:
        if p.kind in ("skip", "conflict"):
            continue
        a = p.asset
        try:
            if p.kind == "create":
                if not validate_name(client, a.name):
                    raise ValueError(f'name "{a.name}" is not valid or already used by another object')
                asset_id = client.guarded_mutation(f"newAssetByWizard {a.name}", lambda: new_asset_by_wizard(client, a, profile))
                created += 1
                log.info(f"CREATED {a.name} ({asset_id}) [{'BYOC' if a.own_certificate else 'CPManaged'}]")
                if a.host:
                    try:
                        client.guarded_mutation(f"Host header {a.name}", lambda: set_host_header(client, asset_id, [], a.host))
                        log.info(f"HOST    {a.name}: Host {a.host}")
                    except (WafApiError, ValueError) as e:
                        failures.append(f"{a.name}: created, but Host header failed: {e}")
                        log.error(f"{a.name}: created, but Host header failed (re-run to retry): {e}")
            else:
                ex = p.existing
                assert ex is not None and a.host
                client.guarded_mutation(f"Host header {a.name}", lambda: set_host_header(client, ex.id, ex.proxy_setting, a.host))
                host_updated += 1
                log.info(f"HOST    {a.name}: Host {current_host(ex) or '(none)'} → {a.host}")
        except (WafApiError, ValueError) as e:
            failures.append(f"{a.name}: {e}")
            log.error(f"FAILED  {a.name}: {e}")

    # 4. Single publish + enforce — never when a failed call left residue in
    # the draft (it could hold a half-applied change).
    def discard() -> None:
        try:
            client.discard_changes()
        except WafApiError as e:
            log.error(f"discardChanges failed: {e}")

    if client.dirty:
        failures.append("a failed call left changes in the draft — not published")
        log.error("A failed call left changes in the draft — NOT publishing.")
        if before.draft_changes == 0:
            log.warn("Discarding this run's draft (successful items included). Fix the errors and re-run: completed items are skipped.")
            discard()
        else:
            log.warn("Draft left as is (it also contains changes not made by this run). Review it in the portal before publishing.")
    elif no_enforce:
        log.info("--no-enforce: changes left pending. Apply them with `waf-assets enforce`.")
    else:
        r = client.publish_and_enforce()
        if not r.ok:
            failures.append(f"publish/enforce: {r.reason}")
            log.error(f"Publish/enforce failed: {r.reason}")
            if not r.published and before.draft_changes == 0 and (created or host_updated):
                log.warn("Discarding this run's unpublished changes...")
                discard()
            elif not r.published:
                log.warn("Draft left as is (it contains changes not made by this run). Review it in the portal.")
        else:
            log.info(f"Publish/enforce: {r.reason}")

    log.info(f"Summary: {created} created, {host_updated} Host updated, {count('skip')} skipped, {len(failures)} problem(s).")
    return 1 if failures else 0
