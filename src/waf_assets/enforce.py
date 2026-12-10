"""``waf-assets enforce``: applies whatever is pending in the tenant.

  - draft changes (not published) -> publish, wait for the PublishPolicy
                                     task, then enforce
  - published but not enforced    -> enforce
  - nothing pending               -> nothing (unless --force)

--force exists for states such as "Certificate issued. Enforce policy to
proceed.", which do not always show up as pending. --status is read-only.
"""

from __future__ import annotations

from .api import Logger, WafClient, credentials_from_env, run_log_path


def run(*, force: bool, status_only: bool, client: WafClient | None = None) -> int:
    log = client.log if client else Logger(None if status_only else run_log_path("enforce"))
    client = client or WafClient(credentials_from_env(), logger=log)
    if status_only:
        s = client.pending_state()
        log.info(f"Draft changes (not published): {s.draft_changes}")
        log.info(f"Published, not enforced:       {s.unenforced_sessions}")
        return 0
    r = client.publish_and_enforce(force=force)
    if not r.ok:
        log.error(f"Publish/enforce failed: {r.reason}")
        return 1
    log.info("Done: policy enforced." if r.enforced else f"Done: {r.reason}.")
    return 0
