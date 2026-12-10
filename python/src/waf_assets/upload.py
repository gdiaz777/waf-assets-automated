"""``waf-assets upload``: uploads BYOC certificates from certificates.yaml.

Each certificate is created under its YAML ``name``, which is the name shown
in the portal and the one apply.yaml refers to. Names are UNIQUE on the
platform: a renewed certificate needs a new name. It does NOT link anything
(that is ``waf-assets apply``).

Re-runs are idempotent: a certificate whose leaf is already on the platform is
not uploaded again. Publish + enforce runs once at the end, only if something
was uploaded; --no-enforce leaves it pending (e.g. to apply right after and
enforce once).

The private key never travels in clear: it is encrypted locally with AES-CBC
and the AES key with the RSA-OAEP public key handed out by the backend.
"""

from __future__ import annotations

from typing import Any

from .api import ConfigError, Logger, WafApiError, WafClient, credentials_from_env, finish_run, load_yaml_file, read_profile_config, run_log_path
from .certs import (
    LoadedCert,
    cert_covers,
    create_saas_certificate,
    encrypt_private_key,
    explain_create_error,
    find_uploaded_certificate,
    get_encryption_public_key,
    load_certificate,
)


def validate_certificates_config(config: dict) -> list[dict]:
    """Configuration problems stop the run before any API call."""
    if "apply" in config or "urls" in config:
        raise ConfigError(
            "certificates.yaml must only contain configuration: and certificates:. Move the `apply:` entries to apply.yaml "
            "(certificate = the certificate's name in the portal); the legacy `urls:` format is no longer supported"
        )
    lst: Any = config.get("certificates")
    if not isinstance(lst, list) or not lst:
        raise ConfigError("certificates.yaml: `certificates:` must be a non-empty list")
    names = [str((c or {}).get("name") or "").strip() if isinstance(c, dict) else "" for c in lst]
    seen: set[str] = set()
    for n in names:
        if n and n in seen:
            raise ConfigError(f'duplicate certificate name "{n}" in certificates: (names are unique on the platform)')
        seen.add(n)
    return [c if isinstance(c, dict) else {} for c in lst]


def run(*, no_enforce: bool, config_path: str = "certificates.yaml", client: WafClient | None = None) -> int:
    log = client.log if client else Logger(run_log_path("upload-certificates"))

    # 1. Configuration — before touching the API.
    config = load_yaml_file(config_path)
    profile_name, yaml_region = read_profile_config(config, config_path)
    entries = validate_certificates_config(config)
    log.info(f"{len(entries)} certificate(s) to upload{' (--no-enforce)' if no_enforce else ''}")

    # 2. Login + profile (real region from the API).
    client = client or WafClient(credentials_from_env(), logger=log)
    profile = client.resolve_profile(profile_name, yaml_region)
    before = client.pending_state()
    if before.draft_changes > 0:
        log.warn(f"The tenant already has {before.draft_changes} unpublished change(s) not made by this run — they will be published too, and will not be discarded if the publish fails.")

    # 3. Upload one at a time; a failure does not stop the batch.
    failures: list[str] = []

    def fail(name: str, msg: str) -> None:
        failures.append(f"{name}: {msg}")
        log.error(f"UPLOAD FAILED {name}: {msg}")

    changed = False
    for entry in entries:
        name = str(entry.get("name") or "").strip() or "(no name)"
        log.info(f'--------- upload "{name}" ---------')
        domain = str(entry.get("domain") or "").strip().lower()
        try:
            if not domain:
                raise ValueError("`domain` is required (an existing asset domain covered by the certificate)")
            cert: LoadedCert = load_certificate(entry)
        except ValueError as e:
            fail(name, str(e))
            continue
        for w in cert.warnings:
            log.warn(f"{name}: {w}")
        if not cert_covers(cert.info.names, domain):
            fail(name, f"domain {domain} is not covered by the certificate ({', '.join(cert.info.names)})")
            continue
        try:
            existing = find_uploaded_certificate(client, profile.region, domain, cert.leaf)
            if existing:
                log.info(f"UPLOAD SKIPPED {name}: this certificate is already on the platform ({existing})")
                continue
            public_key = get_encryption_public_key(client, profile.id, profile.region)
            enc_data, enc_key = encrypt_private_key(cert.key, public_key)
            cert_id = client.guarded_mutation(
                f"createSaasCertificate {name}",
                lambda: create_saas_certificate(client, profile.id, profile.region, domain, enc_data, enc_key, cert),
            )
            changed = True
            log.info(f"UPLOAD OK {name} → {cert_id} (expires {cert.info.not_after.date().isoformat()}; SAN {', '.join(cert.info.names)})")
        except (WafApiError, ValueError) as e:
            fail(name, explain_create_error(name, str(e)))

    # 4. A single publish + enforce at the end.
    failures += finish_run(
        client,
        changed=changed,
        no_enforce=no_enforce,
        draft_before=before.draft_changes,
        enforce_hint="Run `waf-assets apply` (it publishes everything) or `waf-assets enforce`.",
    )
    log.info(f"Summary: {len(failures)} problem(s).")
    return 1 if failures else 0
