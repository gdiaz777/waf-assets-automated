"""Shared client for the Check Point Infinity Portal WAF GraphQL API.

One robust implementation used by every command:

- Login with token renewal (the JWT lasts 30 min) and one retry on 401.
- Timeouts on every request. GraphQL errors returned with HTTP 200 and
  non-JSON bodies (e.g. a gateway 502 HTML page) become ``WafApiError``
  instead of crashing or being silently ignored.
- Queries are retried on network errors / 5xx; mutations are NOT (a retry
  could duplicate the change).
- "current session is publishing" (another publish running with the same API
  key) is rejected before processing: every operation waits and retries,
  mutations included.
- Task polling that never mistakes an error for "finished".
- ``publish_and_enforce`` in the portal's order (publish -> wait for the
  PublishPolicy task -> enforce -> wait for the EnforcePolicy task), only when
  something is actually pending.
- ``guarded_mutation`` detects failed calls that still left changes in the
  draft; ``finish_run`` never publishes such a run.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

import httpx
import yaml

DEFAULT_GRAPHQL_URL = "https://cloudinfra-gw.portal.checkpoint.com/app/waf//graphql"
PROFILE_TYPES = ["Docker", "CloudGuardAppSecGateway", "Embedded", "Kubernetes", "AppSecSaaS"]

# Task statuses that mean "keep waiting". Anything else is terminal.
NON_TERMINAL_TASK_STATUSES = {"InProgress", "Pending", "Queued", "Created"}

T = TypeVar("T")


class WafApiError(Exception):
    """Any failure talking to the API (HTTP, GraphQL errors, timeouts...)."""

    def __init__(self, message: str, code: str | None = None, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status


class ConfigError(Exception):
    """Bad configuration or usage: the run stops before touching the API (exit 2)."""


# ---------------------------------------------------------------------------
# Logger: console + append-only run log file.
# ---------------------------------------------------------------------------


class Logger:
    def __init__(self, file_path: str | None = None):
        self.file_path = file_path

    def info(self, msg: str) -> None:
        self._write("INFO", msg)

    def warn(self, msg: str) -> None:
        self._write("WARN", msg)

    def error(self, msg: str) -> None:
        self._write("ERROR", msg)

    def _write(self, level: str, msg: str) -> None:
        if level == "INFO":
            print(msg, flush=True)
        else:
            print(f"{level}: {msg}", file=sys.stderr, flush=True)
        if not self.file_path:
            return
        try:
            with open(self.file_path, "a", encoding="utf-8") as f:
                f.write(f"{datetime.now(timezone.utc).isoformat()} {level} {msg}\n")
        except OSError:
            pass  # logging must never break the run


def run_log_path(suffix: str) -> str:
    """Run log in the current directory: YYYY-MM-DD-HH-MM_<suffix>_output.log"""
    return f"./{datetime.now().strftime('%Y-%m-%d-%H-%M')}_{suffix}_output.log"


# ---------------------------------------------------------------------------
# Config / environment helpers.
# ---------------------------------------------------------------------------


def load_yaml_file(path: str) -> dict:
    """Reads and parses a YAML mapping. Raises ConfigError with a readable message."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror or e}") from None
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ConfigError(f"invalid YAML in {path}: {e}") from None
    if not isinstance(parsed, dict):
        raise ConfigError(f"{path} is empty or not a YAML mapping")
    return parsed


def read_profile_config(config: dict, path: str) -> tuple[str, str | None]:
    """Reads the ``configuration:`` block shared by every YAML file."""
    c = config.get("configuration")
    if not isinstance(c, dict) or not isinstance(c.get("profile"), str) or not c["profile"].strip():
        raise ConfigError(f"{path}: configuration.profile is required")
    region = c.get("region")
    if region is not None and not isinstance(region, str):
        raise ConfigError(f"{path}: configuration.region must be a string")
    return c["profile"].strip(), region.strip() if region else None


def load_env_file(path: str, *, required: bool = False) -> None:
    """Loads KEY=VALUE lines into the environment without overriding variables
    that are already set (so values exported in the shell, e.g. by
    ``dotenvx run --``, win). Plain .env syntax: comments, ``export``, single
    or double quotes, `` # comment`` after an unquoted value. Values encrypted
    by dotenvx are refused with a hint instead of being used as secrets."""
    p = Path(path)
    if not p.is_file():
        if required:
            raise ConfigError(f"env file {path} not found")
        return
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read env file {path}: {e}") from None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        line = line.removeprefix("export ")
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if value[:1] in ("'", '"') and value[0] in value[1:]:
            value = value[1:value.index(value[0], 1)]
        else:
            value = re.sub(r"\s+#.*$", "", value)
        if value.startswith("encrypted:") and not os.environ.get(key):
            raise ConfigError(f"{path}: {key} is encrypted by dotenvx — run the command under `dotenvx run -- waf-assets ...`")
        os.environ.setdefault(key, value)


@dataclass
class Credentials:
    auth_url: str
    client_id: str
    access_key: str


def credentials_from_env() -> Credentials:
    """Reads WAFAUTHURL / WAFKEY / WAFSECRET (names only are ever reported)."""
    names = ["WAFAUTHURL", "WAFKEY", "WAFSECRET"]
    missing = [n for n in names if not os.environ.get(n)]
    if missing:
        raise ConfigError(f"missing environment variable(s): {', '.join(missing)} (put them in .env or export them)")
    return Credentials(os.environ["WAFAUTHURL"], os.environ["WAFKEY"], os.environ["WAFSECRET"])


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass
class Profile:
    id: str
    name: str
    region: str


@dataclass
class ProxySetting:
    id: str
    key: str
    value: str


@dataclass
class WebAsset:
    id: str
    name: str
    asset_type: str
    urls: list[str]
    upstream: str | None = None
    proxy_setting: list[ProxySetting] = field(default_factory=list)


@dataclass
class PendingState:
    draft_changes: int        # sessionStatus.numberOfChanges (not yet published)
    unenforced_sessions: int  # published but not yet enforced


@dataclass
class PublishEnforceResult:
    ok: bool
    published: bool
    enforced: bool
    reason: str


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

_Q_PROFILES = "query ConfigProfiles($filters: ProfileFilter) {\n  getProfiles(filters: $filters) {\n    id\n    name\n    profileType\n    ... on AppSecSaaSProfile {\n      region\n    }\n  }\n}\n"
_Q_ASSETS = "query WafAssetsDetails($matchSearch: [String], $globalObject: Boolean, $filters: AssetsFilter, $paging: Paging) {\n  getWafAssets(matchSearch: $matchSearch, globalObject: $globalObject, filters: $filters, paging: $paging) {\n    assets {\n      id\n      name\n      assetType\n      ... on WebApplicationAsset {\n        URLs { id URL }\n        upstreamURL\n        proxySetting { id key value }\n      }\n    }\n  }\n}\n"
_Q_TASK = "query Task($id: ID!) {\n  getTask(id: $id) {\n    id\n    type\n    status\n    message\n    errorCode\n    taskData {\n      publishData {\n        isValid\n        errors { message }\n        warnings { message }\n        isNginxErrors\n      }\n    }\n  }\n}\n"
_Q_SESSION = "query sessionStatus {\n  sessionStatus {\n    numberOfChanges\n  }\n}\n"
_Q_UNENFORCED = "query getUnenforcedPublishedSessions {\n  getUnenforcedPublishedSessions {\n    id\n  }\n}\n"
_M_PUBLISH = "mutation asyncPublishChanges($profileTypes: [ProfileType!], $skipNginxValidation: Boolean) {\n  asyncPublishChanges(profileTypes: $profileTypes, skipNginxValidation: $skipNginxValidation)\n}\n"
_M_ENFORCE = "mutation enforcePolicy($profilesIds: [ID!], $profileTypes: [ProfileType!]) {\n  enforcePolicy(profilesIds: $profilesIds, profileTypes: $profileTypes) {\n    id\n    status\n  }\n}\n"
_M_DISCARD = "mutation discardChanges {\n  discardChanges\n}\n"


class WafClient:
    def __init__(
        self,
        creds: Credentials,
        *,
        graphql_url: str = DEFAULT_GRAPHQL_URL,
        timeout: float = 60.0,          # seconds per request
        query_retries: int = 2,         # extra attempts for queries on transient errors
        retry_delay: float = 2.0,       # base backoff in seconds (x attempt)
        busy_retries: int = 12,         # attempts while another publish is running
        busy_delay: float = 5.0,        # wait between those attempts
        logger: Logger | None = None,
        transport: httpx.BaseTransport | None = None,  # tests only
        sleep: Callable[[float], None] = time.sleep,     # tests only
    ):
        self.creds = creds
        self.graphql_url = graphql_url
        self.timeout = timeout
        self.query_retries = query_retries
        self.retry_delay = retry_delay
        self.busy_retries = busy_retries
        self.busy_delay = busy_delay
        self.log = logger or Logger()
        self._sleep = sleep
        self._http = httpx.Client(timeout=timeout, transport=transport)
        self.token: str | None = None
        self.token_expires_at = 0.0  # epoch seconds
        # Set when a failed mutation still left changes in the draft (see
        # guarded_mutation). A run with dirty=True must not publish.
        self.dirty = False

    # ---- auth --------------------------------------------------------------

    def login(self) -> None:
        try:
            r = self._http.post(self.creds.auth_url, json={"clientId": self.creds.client_id, "accessKey": self.creds.access_key})
        except httpx.HTTPError as e:
            raise WafApiError(f"login request failed: {e}") from None
        body = _safe_json(r.text)
        token = ((body or {}).get("data") or {}).get("token") if isinstance(body, dict) else None
        if r.status_code >= 400 or not token:
            raise WafApiError(f"login failed: HTTP {r.status_code} {_snippet(body if body is not None else r.text)}", status=r.status_code)
        self.token = token
        ttl = float(body["data"].get("expiresIn") or 1800)
        self.token_expires_at = time.time() + ttl
        self.log.info(f"Login successful (token valid {round(ttl / 60)} min)")

    # ---- GraphQL -------------------------------------------------------------

    def gql(self, operation_name: str, query: str, variables: dict | None = None) -> Any:
        """Executes an operation and returns ``data``. Raises WafApiError on any
        failure (HTTP, GraphQL errors, non-JSON, timeout)."""
        is_mutation = re.match(r"^\s*mutation\b", query) is not None
        max_attempts = 1 if is_mutation else 1 + self.query_retries
        auth_retried = False
        busy_retried = 0
        attempt = 1
        while True:
            # Renew 2 minutes before expiry.
            if not self.token or time.time() > self.token_expires_at - 120:
                self.login()
            try:
                r = self._http.post(
                    self.graphql_url,
                    headers={"Authorization": f"Bearer {self.token}"},
                    json={"operationName": operation_name, "variables": variables or {}, "query": query},
                )
            except httpx.HTTPError as e:
                # Network error or timeout. A mutation may or may not have been
                # applied: never retried.
                err = WafApiError(f"{operation_name}: request failed: {type(e).__name__}: {e}")
                if attempt < max_attempts:
                    self._backoff(attempt, err)
                    attempt += 1
                    continue
                raise err from None

            body = _safe_json(r.text)
            if r.status_code == 401 and not auth_retried:
                # Rejected before being processed: safe to retry once,
                # mutations included.
                auth_retried = True
                self.log.warn(f"{operation_name}: HTTP 401 — renewing token and retrying")
                self.token_expires_at = 0
                continue
            if r.status_code >= 400:
                err = WafApiError(f"{operation_name}: HTTP {r.status_code} {_snippet(body if body is not None else r.text)}", _first_code(body), r.status_code)
                if r.status_code >= 500 and attempt < max_attempts:
                    self._backoff(attempt, err)
                    attempt += 1
                    continue
                raise err
            if body is None or not isinstance(body, dict):
                raise WafApiError(f"{operation_name}: non-JSON response: {_snippet(r.text)}", status=r.status_code)
            errors = body.get("errors")
            if errors:
                msg = "; ".join((e.get("message") if isinstance(e, dict) else None) or json.dumps(e) for e in errors)
                if re.search(r"session is publishing", msg, re.I) and busy_retried < self.busy_retries:
                    # Rejected before processing because a publish is running
                    # for this API key: safe to wait and retry, mutations too.
                    busy_retried += 1
                    self.log.warn(f"{operation_name}: a publish is in progress — waiting {self.busy_delay:g}s ({busy_retried}/{self.busy_retries})")
                    self._sleep(self.busy_delay)
                    continue
                raise WafApiError(f"{operation_name}: {msg}", _first_code(body), r.status_code)
            return body.get("data")

    def try_gql(self, operation_name: str, query: str, variables: dict | None = None) -> Any | None:
        """Like gql() but logs and returns None instead of raising."""
        try:
            return self.gql(operation_name, query, variables)
        except WafApiError as e:
            self.log.error(str(e))
            return None

    def _backoff(self, attempt: int, err: Exception) -> None:
        delay = self.retry_delay * attempt
        self.log.warn(f"{err} — retry {attempt}/{self.query_retries} in {delay:g}s")
        self._sleep(delay)

    # ---- profiles / assets -----------------------------------------------------

    def resolve_profile(self, name: str, yaml_region: str | None = None) -> Profile:
        """Resolves an AppSecSaaS profile by exact name. The region returned is the
        profile's REAL region; a different YAML region is reported and ignored
        (a mismatch breaks certificate handling)."""
        data = self.gql("ConfigProfiles", _Q_PROFILES, {"filters": {"profileType": ["AppSecSaaS"]}})
        profiles = (data or {}).get("getProfiles") or []
        match = next((p for p in profiles if p.get("name") == name), None)
        if not match:
            available = ", ".join(p.get("name", "?") for p in profiles) or "(none)"
            raise ConfigError(f'no AppSecSaaS profile named "{name}". Available: {available}')
        region = match.get("region") or ""
        if yaml_region and region and yaml_region != region:
            self.log.warn(f'configuration.region "{yaml_region}" does not match the profile\'s real region "{region}" — using "{region}"')
        self.log.info(f'Profile "{match["name"]}" → {match["id"]} ({region})')
        return Profile(match["id"], match["name"], region)

    def list_web_assets(self) -> list[WebAsset]:
        """Every Web Application asset of the tenant (paginated)."""
        page_size = 100  # API maximum
        out: list[WebAsset] = []
        offset = 0
        while True:
            data = self.gql("WafAssetsDetails", _Q_ASSETS, {
                "matchSearch": [""], "globalObject": False, "filters": {"class": ["workload"]},
                "paging": {"offset": offset, "limit": page_size},
            })
            page = ((data or {}).get("getWafAssets") or {}).get("assets") or []
            for a in page:
                out.append(WebAsset(
                    id=a["id"], name=a["name"], asset_type=a.get("assetType") or "",
                    urls=[u["URL"] for u in (a.get("URLs") or [])],
                    upstream=a.get("upstreamURL"),
                    proxy_setting=[ProxySetting(p["id"], p["key"], p["value"]) for p in (a.get("proxySetting") or [])],
                ))
            if len(page) < page_size:
                return out
            offset += page_size

    # ---- tasks -------------------------------------------------------------------

    def get_task(self, task_id: str) -> dict:
        data = self.gql("Task", _Q_TASK, {"id": task_id})
        task = (data or {}).get("getTask")
        if not task or not task.get("status"):
            raise WafApiError(f"Task {task_id}: response without status")
        return task

    def wait_for_task(self, task_id: str, *, timeout: float = 30 * 60, interval: float = 2.0, max_consecutive_errors: int = 5) -> dict:
        """Polls until the task reaches a terminal status. Transient errors are
        tolerated (up to max_consecutive_errors in a row) but NEVER treated as
        completion. The default timeout is long on purpose: a publish that
        provisions a CPManaged certificate can take minutes."""
        deadline = time.monotonic() + timeout
        errors = 0
        last_status = ""
        while time.monotonic() < deadline:
            try:
                task = self.get_task(task_id)
                errors = 0
                if task["status"] != last_status:
                    self.log.info(f"Task {task.get('type') or task_id}: {task['status']}")
                    last_status = task["status"]
                if task["status"] not in NON_TERMINAL_TASK_STATUSES:
                    return task
            except WafApiError as e:
                errors += 1
                self.log.warn(f"polling task {task_id} failed ({errors}/{max_consecutive_errors}): {e}")
                if errors >= max_consecutive_errors:
                    raise WafApiError(f"task {task_id}: giving up after {max_consecutive_errors} consecutive polling errors") from None
            self._sleep(interval)
        raise WafApiError(f"task {task_id} still not finished after {round(timeout)}s")

    # ---- publish / enforce ---------------------------------------------------------

    def draft_count(self) -> int:
        data = self.gql("sessionStatus", _Q_SESSION)
        return int(((data or {}).get("sessionStatus") or {}).get("numberOfChanges") or 0)

    def guarded_mutation(self, what: str, fn: Callable[[], T]) -> T:
        """Runs a mutation (fn signals failure by raising or returning False;
        any other return value, None included, is success — unlike the Deno
        version, where null also means failure: Python cannot tell a "void"
        function from one returning None, so failures must raise).
        On failure, checks whether the backend left a change in the draft anyway
        and, if so (or if that cannot be checked), sets ``dirty``.

        Observed (Dec 2026): linkSaasCertificate with an unknown certificateId
        answers with a back-end error AND unlinks the domain from its current
        certificate in the draft; publishing that would leave the domain
        without a certificate."""
        try:
            before: int | None = self.draft_count()
        except WafApiError:
            before = None
        error: BaseException | None = None
        result: Any = None
        try:
            result = fn()
            if result is not False:
                return result
        except Exception as e:
            error = e
        try:
            after: int | None = self.draft_count()
        except WafApiError:
            after = None
        if before is None or after is None or after > before:
            self.dirty = True
            detail = "the draft could not be checked" if before is None or after is None else f"the draft grew from {before} to {after} change(s)"
            self.log.error(f"{what} failed but {detail} — this run will NOT publish.")
        if error is not None:
            raise error
        return result

    def pending_state(self) -> PendingState:
        s = self.gql("sessionStatus", _Q_SESSION)
        u = self.gql("getUnenforcedPublishedSessions", _Q_UNENFORCED)
        return PendingState(
            draft_changes=int(((s or {}).get("sessionStatus") or {}).get("numberOfChanges") or 0),
            unenforced_sessions=len((u or {}).get("getUnenforcedPublishedSessions") or []),
        )

    def publish(self) -> dict:
        """Publishes the draft and waits for the PublishPolicy task. Raises if it
        did not succeed or is not valid."""
        data = self.gql("asyncPublishChanges", _M_PUBLISH, {"profileTypes": PROFILE_TYPES})
        task_id = (data or {}).get("asyncPublishChanges")
        if not task_id:
            raise WafApiError("asyncPublishChanges returned no task id")
        task = self.wait_for_task(task_id)
        pd = ((task.get("taskData") or {}).get("publishData")) or {}
        for w in pd.get("warnings") or []:
            self.log.warn(f"publish warning: {w.get('message')}")
        if task["status"] != "Succeeded" or pd.get("isValid") is False:
            errs = "; ".join(e.get("message", "") for e in pd.get("errors") or [])
            msg = f"publish {task['status']}"
            if task.get("message"):
                msg += f": {task['message']}"
            if errs:
                msg += f" — {errs}"
            raise WafApiError(msg)
        return task

    def enforce(self) -> dict:
        """Enforces and waits for the EnforcePolicy task. Raises unless Succeeded."""
        data = self.gql("enforcePolicy", _M_ENFORCE, {"profilesIds": [], "profileTypes": PROFILE_TYPES})
        task_id = ((data or {}).get("enforcePolicy") or {}).get("id")
        if not task_id:
            raise WafApiError("enforcePolicy returned no task id")
        task = self.wait_for_task(task_id)
        if task["status"] != "Succeeded":
            msg = f"enforce {task['status']}"
            if task.get("message"):
                msg += f": {task['message']}"
            if task.get("errorCode"):
                msg += f" ({task['errorCode']})"
            raise WafApiError(msg)
        return task

    def publish_and_enforce(self, *, force: bool = False) -> PublishEnforceResult:
        """publish (if there is a draft) -> enforce (if there is anything to
        enforce). ``force`` enforces even when nothing looks pending: some
        certificate states need an enforce without showing up as pending."""
        try:
            state = self.pending_state()
        except WafApiError as e:
            return PublishEnforceResult(False, False, False, f"cannot read pending state: {e}")
        self.log.info(f"Pending: {state.draft_changes} draft change(s), {state.unenforced_sessions} published-not-enforced session(s)")
        if state.draft_changes == 0 and state.unenforced_sessions == 0 and not force:
            return PublishEnforceResult(True, False, False, "nothing pending")
        published = False
        if state.draft_changes > 0:
            self.log.info("Publishing...")
            try:
                self.publish()
                published = True
            except WafApiError as e:
                return PublishEnforceResult(False, False, False, str(e))
        self.log.info("Enforcing...")
        try:
            self.enforce()
        except WafApiError as e:
            return PublishEnforceResult(False, published, False, str(e))
        return PublishEnforceResult(True, published, True, "published and enforced")

    def discard_changes(self) -> bool:
        data = self.gql("discardChanges", _M_DISCARD)
        return (data or {}).get("discardChanges") is True


def finish_run(client: WafClient, *, changed: bool, no_enforce: bool, draft_before: int, enforce_hint: str) -> list[str]:
    """End of a run that made changes item by item: never publishes a dirty run,
    honours --no-enforce, publishes + enforces once otherwise, and rolls back
    when that fails and the draft was only ours. Returns the problems to add
    to the run's failure count."""
    log = client.log

    def discard_if_ours() -> None:
        if draft_before == 0:
            log.warn("Discarding this run's draft (successful items included). Fix the errors and re-run: completed items are skipped.")
            try:
                client.discard_changes()
            except WafApiError as e:
                log.error(f"discardChanges failed: {e}")
        else:
            log.warn("Draft left as is (it also contains changes not made by this run). Review it in the portal before publishing.")

    if client.dirty:
        log.error("A failed call left changes in the draft — NOT publishing.")
        discard_if_ours()
        return ["a failed call left changes in the draft — not published"]
    if not changed:
        log.info("No changes in this run — skipping publish/enforce.")
        return []
    if no_enforce:
        log.info(f"--no-enforce: changes left pending. {enforce_hint}")
        return []
    r = client.publish_and_enforce()
    if r.ok:
        log.info(f"Publish/enforce: {r.reason}")
        return []
    log.error(f"Publish/enforce failed: {r.reason}")
    if not r.published:
        discard_if_ours()
    return [f"publish/enforce: {r.reason}"]


# ---------------------------------------------------------------------------
# small utils
# ---------------------------------------------------------------------------


def _safe_json(text: str) -> Any | None:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _snippet(v: Any) -> str:
    s = v if isinstance(v, str) else json.dumps(v)
    return s[:300] + "…" if len(s) > 300 else s


def _first_code(body: Any) -> str | None:
    try:
        return body["errors"][0]["extensions"]["code"]
    except (KeyError, IndexError, TypeError):
        return None
