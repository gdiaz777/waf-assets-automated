"""``waf-assets apply``: links certificates already on the platform to asset
domains, from apply.yaml.

Certificates are referenced by their NAME IN THE PORTAL (unique on the
platform) or by certificate_id; it works for certificates uploaded with
``waf-assets upload`` and for those uploaded by hand in the portal. No
certificate files or private keys are needed.

Before any change a plan is printed: LINK / SKIP (already linked) / ERROR.
Every check is local against the platform's data, so linkSaasCertificate is
never called blind (an unknown certificateId makes the backend unlink the
domain in the draft). Linking a domain to a different certificate replaces the
previous one; the old certificate stays on the platform, unlinked.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from .api import ConfigError, Logger, WafApiError, WafClient, credentials_from_env, finish_run, load_yaml_file, read_profile_config, run_log_path
from .certs import ApplyAction, link_saas_certificate, list_all_certificates, plan_apply


def describe(a: ApplyAction) -> str:
    if a.kind == "link":
        assert a.cert
        old = f' (replaces "{", ".join(c.name or c.certificate_id for c in a.replaces)}")' if a.replaces else ""
        return f'LINK   {a.domain} ← "{a.cert.name}" ({a.cert.certificate_id}){old}'
    if a.kind == "skip":
        assert a.cert
        return f'SKIP   {a.domain} ← "{a.cert.name}": already linked'
    return f"ERROR  {a.domain} ← {a.label}: {a.reason}"


def asset_hostnames(urls: list[str]) -> set[str]:
    out: set[str] = set()
    for u in urls:
        try:
            h = urlsplit(u).hostname
        except ValueError:
            continue
        if h:
            out.add(h.lower())
    return out


def run(*, dry_run: bool, no_enforce: bool, config_path: str = "apply.yaml", client: WafClient | None = None) -> int:
    log = client.log if client else Logger(None if dry_run else run_log_path("apply-certificates"))

    # 1. Configuration — before touching the API.
    config = load_yaml_file(config_path)
    profile_name, yaml_region = read_profile_config(config, config_path)
    if not isinstance(config.get("apply"), list) or not config["apply"]:
        raise ConfigError("apply.yaml: `apply:` must be a non-empty list")

    # 2. Tenant state + plan.
    client = client or WafClient(credentials_from_env(), logger=log)
    profile = client.resolve_profile(profile_name, yaml_region)
    platform = list_all_certificates(client, profile.region)
    domains = asset_hostnames([u for a in client.list_web_assets() for u in a.urls])
    plan = plan_apply(config["apply"], platform, domains)

    log.info(f"Plan ({'dry run' if dry_run else 'execute'}):")
    for a in plan:
        log.info(f"  {describe(a)}")  # the label already says LINK / SKIP / ERROR
    failures = [f"{a.domain}: {a.reason}" for a in plan if a.kind == "error"]
    to_link = [a for a in plan if a.kind == "link"]
    skipped = sum(1 for a in plan if a.kind == "skip")
    if dry_run:
        log.info(f"Dry run: {len(to_link)} to link, {skipped} already linked, {len(failures)} problem(s). Nothing changed.")
        return 1 if failures else 0

    before = client.pending_state()
    if before.draft_changes > 0:
        log.warn(f"The tenant already has {before.draft_changes} unpublished change(s) not made by this run (e.g. a previous upload --no-enforce) — they will be published too, and will not be discarded if the publish fails.")

    # 3. Link. A failure does not stop the batch.
    changed = False
    for a in to_link:
        assert a.cert
        cert = a.cert
        try:
            ok = client.guarded_mutation(f"linkSaasCertificate {a.domain}", lambda: link_saas_certificate(client, a.domain, cert.certificate_id))
            if not ok:
                raise WafApiError("linkSaasCertificate returned false")
            changed = True
            log.info(f'LINKED {a.domain} ← "{cert.name}"')
        except WafApiError as e:
            failures.append(f"{a.domain}: {e}")
            log.error(f"FAILED {a.domain}: {e}")

    # 4. A single publish + enforce. Pending changes from an earlier
    # `upload --no-enforce` are published here too.
    failures += finish_run(
        client,
        changed=changed or before.draft_changes > 0,
        no_enforce=no_enforce,
        draft_before=before.draft_changes,
        enforce_hint="Apply them with `waf-assets enforce`.",
    )
    log.info(f"Summary: {len(to_link)} to link, {skipped} already linked, {len(failures)} problem(s).")
    return 1 if failures else 0
