from __future__ import annotations

import httpx
import pytest

from waf_assets import api as api_mod
from waf_assets.api import ConfigError, WafApiError

Q = "query x { x }"
M = "mutation m { m }"


def gql_error(msg: str, code: str | None = None) -> httpx.Response:
    err: dict = {"message": msg}
    if code:
        err["extensions"] = {"code": code}
    return httpx.Response(200, json={"errors": [err]})


def sequence(*items):
    it = iter(items)

    def h(_v):
        item = next(it)
        if isinstance(item, Exception):
            raise item
        return item

    return h


def test_gql_returns_data_and_logs_in_once(api, make_client):
    api.on("x", {"x": 1})
    c = make_client()
    assert c.gql("x", Q) == {"x": 1}
    assert c.gql("x", Q) == {"x": 1}
    assert api.logins == 1


def test_graphql_errors_with_http_200(api, make_client):
    api.on("x", gql_error("boom", "domain-not-found"))
    with pytest.raises(WafApiError) as e:
        make_client().gql("x", Q)
    assert e.value.code == "domain-not-found" and "boom" in str(e.value)


def test_gateway_502_html_on_query_is_retried_then_error(api, make_client, sleeps):
    api.on("x", httpx.Response(502, text="<html>Bad gateway</html>"))
    with pytest.raises(WafApiError, match="HTTP 502"):
        make_client().gql("x", Q)
    assert len(api.calls) == 3 and sleeps == [2.0, 4.0]


def test_transient_503_then_ok(api, make_client):
    api.on("x", sequence(httpx.Response(503, text="busy"), {"x": 2}))
    assert make_client().gql("x", Q) == {"x": 2}


def test_502_on_mutation_not_retried(api, make_client):
    api.on("m", httpx.Response(502, text="bad"))
    with pytest.raises(WafApiError):
        make_client().gql("m", M)
    assert len(api.calls) == 1


def test_session_is_publishing_waits_and_retries_mutations_too(api, make_client, sleeps):
    busy = gql_error("The current session is publishing")
    api.on("m", sequence(busy, busy, {"m": True}))
    assert make_client().gql("m", M) == {"m": True}
    assert len(api.calls) == 3 and sleeps == [5.0, 5.0]


def test_publish_never_ends_gives_up(api, make_client):
    api.on("x", gql_error("current session is publishing"))
    with pytest.raises(WafApiError, match="publishing"):
        make_client(busy_retries=3).gql("x", Q)
    assert len(api.calls) == 4


def test_non_json_200(api, make_client):
    api.on("x", httpx.Response(200, text="<html>"))
    with pytest.raises(WafApiError, match="non-JSON"):
        make_client().gql("x", Q)


def test_401_relogin_and_retry_once_mutations_too(api, make_client):
    api.on("m", sequence(httpx.Response(401, json={}), {"m": 1}))
    assert make_client().gql("m", M) == {"m": 1}
    assert api.logins == 2


def test_persistent_401(api, make_client):
    api.on("x", httpx.Response(401, json={"message": "no"}))
    with pytest.raises(WafApiError, match="HTTP 401"):
        make_client().gql("x", Q)
    assert api.logins == 2


def test_token_renewed_before_expiry(api, make_client, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(api_mod.time, "time", lambda: now[0])
    api.on("x", {"x": 1})
    c = make_client()
    c.gql("x", Q)
    now[0] += 1800 - 60  # within the 2-minute renewal margin
    c.gql("x", Q)
    assert api.logins == 2


def test_timeout_retried_for_queries_then_error(api, make_client):
    def h(_v):
        raise httpx.ReadTimeout("slow")

    api.on("x", h)
    with pytest.raises(WafApiError, match="ReadTimeout"):
        make_client().gql("x", Q)
    assert len(api.calls) == 3


def test_login_bad_credentials(api, make_client):
    api.login_response = lambda: httpx.Response(401, json={"message": "bad"})
    with pytest.raises(WafApiError, match="login failed"):
        make_client().gql("x", Q)


# ---- tasks -------------------------------------------------------------


def task(status: str, **extra) -> dict:
    return {"getTask": {"id": "t", "type": "PublishPolicy", "status": status, **extra}}


def test_wait_for_task_tolerates_transient_errors(api, make_client):
    api.on("Task", sequence(httpx.Response(500, text="x"), httpx.Response(500, text="x"), httpx.Response(500, text="x"), task("InProgress"), task("Succeeded")))
    c = make_client(query_retries=0)
    assert c.wait_for_task("t")["status"] == "Succeeded"


def test_wait_for_task_persistent_errors_raise(api, make_client):
    api.on("Task", httpx.Response(500, text="x"))
    with pytest.raises(WafApiError, match="consecutive"):
        make_client(query_retries=0).wait_for_task("t")


def test_wait_for_task_timeout(api, make_client):
    api.on("Task", task("InProgress"))
    with pytest.raises(WafApiError, match="still not finished"):
        make_client().wait_for_task("t", timeout=0)


# ---- publish / enforce -----------------------------------------------------


def pending(api, draft: int, unenforced: int) -> None:
    api.on("sessionStatus", {"sessionStatus": {"numberOfChanges": draft}})
    api.on("getUnenforcedPublishedSessions", {"getUnenforcedPublishedSessions": [{"id": str(i)} for i in range(unenforced)]})


def setup_tasks(api, publish_task: dict, enforce_task: dict) -> None:
    api.on("asyncPublishChanges", {"asyncPublishChanges": "pub"})
    api.on("enforcePolicy", {"enforcePolicy": {"id": "enf", "status": "Created"}})
    api.on("Task", lambda v: publish_task if v["id"] == "pub" else enforce_task)


def test_pe_nothing_pending(api, make_client):
    pending(api, 0, 0)
    r = make_client().publish_and_enforce()
    assert r.ok and not r.published and not r.enforced
    assert "asyncPublishChanges" not in api.ops() and "enforcePolicy" not in api.ops()


def test_pe_draft_publish_wait_then_enforce(api, make_client):
    pending(api, 2, 0)
    setup_tasks(api, task("Succeeded"), task("Succeeded"))
    r = make_client().publish_and_enforce()
    assert r.ok and r.published and r.enforced
    ops = [o for o in api.ops() if o in ("asyncPublishChanges", "Task", "enforcePolicy")]
    assert ops == ["asyncPublishChanges", "Task", "enforcePolicy", "Task"]


def test_pe_only_unenforced(api, make_client):
    pending(api, 0, 1)
    setup_tasks(api, task("Succeeded"), task("Succeeded"))
    r = make_client().publish_and_enforce()
    assert r.ok and not r.published and r.enforced
    assert "asyncPublishChanges" not in api.ops()


def test_pe_force(api, make_client):
    pending(api, 0, 0)
    setup_tasks(api, task("Succeeded"), task("Succeeded"))
    assert make_client().publish_and_enforce(force=True).enforced


def test_pe_publish_failed(api, make_client):
    pending(api, 1, 0)
    setup_tasks(api, task("Failed", message="nope"), task("Succeeded"))
    r = make_client().publish_and_enforce()
    assert not r.ok and not r.published and "nope" in r.reason
    assert "enforcePolicy" not in api.ops()


def test_pe_publish_not_valid(api, make_client):
    pending(api, 1, 0)
    bad = task("Succeeded", taskData={"publishData": {"isValid": False, "errors": [{"message": "invalid cfg"}]}})
    setup_tasks(api, bad, task("Succeeded"))
    r = make_client().publish_and_enforce()
    assert not r.ok and "invalid cfg" in r.reason and "enforcePolicy" not in api.ops()


def test_pe_enforce_failed(api, make_client):
    pending(api, 1, 0)
    setup_tasks(api, task("Succeeded"), task("Failed", errorCode="E1"))
    r = make_client().publish_and_enforce()
    assert not r.ok and r.published and not r.enforced and "E1" in r.reason


def test_pe_cannot_read_state(api, make_client):
    api.on("sessionStatus", gql_error("down"))
    r = make_client().publish_and_enforce()
    assert not r.ok and "pending state" in r.reason


# ---- profiles / assets -------------------------------------------------------


def test_resolve_profile(api, make_client):
    api.on("ConfigProfiles", {"getProfiles": [{"id": "p1", "name": "prof", "profileType": "AppSecSaaS", "region": "eu-west-1"}]})
    c = make_client()
    p = c.resolve_profile("prof", "us-east-1")
    assert (p.id, p.region) == ("p1", "eu-west-1")
    with pytest.raises(ConfigError, match="Available: prof"):
        c.resolve_profile("other")


def test_list_web_assets_paginates(api, make_client):
    def h(v):
        off = v["paging"]["offset"]
        n = 100 if off < 200 else 5
        return {"getWafAssets": {"assets": [
            {"id": f"a{off + i}", "name": f"n{off + i}", "assetType": "WebApplication", "URLs": [{"id": "u", "URL": f"https://h{off + i}.test"}],
             "upstreamURL": "https://up", "proxySetting": [{"id": "p", "key": "isSetHeader", "value": "true"}]}
            for i in range(n)]}}

    api.on("WafAssetsDetails", h)
    assets = make_client().list_web_assets()
    assert len(assets) == 205 and assets[-1].urls == ["https://h204.test"] and assets[0].proxy_setting[0].key == "isSetHeader"


# ---- guarded_mutation ------------------------------------------------------------


def test_guarded_success_including_none(api, make_client):
    pending(api, 0, 0)
    c = make_client()
    assert c.guarded_mutation("x", lambda: None) is None
    assert c.guarded_mutation("x", lambda: "id") == "id"
    assert not c.dirty


def test_guarded_failure_leaving_draft_change(api, make_client):
    api.on("sessionStatus", sequence({"sessionStatus": {"numberOfChanges": 0}}, {"sessionStatus": {"numberOfChanges": 1}}))
    c = make_client()

    def boom():
        raise WafApiError("This is embarrassing")

    with pytest.raises(WafApiError, match="embarrassing"):
        c.guarded_mutation("link", boom)
    assert c.dirty


def test_guarded_clean_failure(api, make_client):
    pending(api, 3, 0)
    c = make_client()
    assert c.guarded_mutation("link", lambda: False) is False
    assert not c.dirty


def test_guarded_draft_unreadable_is_dirty(api, make_client):
    api.on("sessionStatus", gql_error("down"))
    c = make_client(query_retries=0)
    with pytest.raises(ValueError):
        c.guarded_mutation("x", lambda: (_ for _ in ()).throw(ValueError("x")))
    assert c.dirty


# ---- finish_run / env ------------------------------------------------------------


def test_finish_run_dirty_discards_only_own_draft(api, make_client):
    api.on("discardChanges", {"discardChanges": True})
    c = make_client()
    c.dirty = True
    assert api_mod.finish_run(c, changed=True, no_enforce=False, draft_before=0, enforce_hint="")
    assert api.ops() == ["discardChanges"]
    api.calls.clear()
    api_mod.finish_run(c, changed=True, no_enforce=False, draft_before=2, enforce_hint="")
    assert api.ops() == []


def test_finish_run_no_changes_or_no_enforce(api, make_client):
    c = make_client()
    assert api_mod.finish_run(c, changed=False, no_enforce=False, draft_before=0, enforce_hint="") == []
    assert api_mod.finish_run(c, changed=True, no_enforce=True, draft_before=0, enforce_hint="") == []
    assert api.ops() == []


def test_load_env_file_does_not_override(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text('# c\nexport A_TEST="one"\nB_TEST=two\n')
    monkeypatch.setenv("B_TEST", "shell")
    monkeypatch.delenv("A_TEST", raising=False)
    api_mod.load_env_file(str(f))
    import os
    assert os.environ["A_TEST"] == "one" and os.environ["B_TEST"] == "shell"


def test_load_env_file_syntax_and_errors(tmp_path, monkeypatch):
    import os
    f = tmp_path / ".env"
    f.write_text("C_TEST=abc # comment\nD_TEST='x # not a comment'\nE_TEST=\"q\" # c\n")
    for k in ("C_TEST", "D_TEST", "E_TEST"):
        monkeypatch.delenv(k, raising=False)
    api_mod.load_env_file(str(f))
    assert (os.environ["C_TEST"], os.environ["D_TEST"], os.environ["E_TEST"]) == ("abc", "x # not a comment", "q")
    with pytest.raises(ConfigError, match="not found"):
        api_mod.load_env_file(str(tmp_path / "missing"), required=True)
    api_mod.load_env_file(str(tmp_path / "missing"))  # default .env is optional
    g = tmp_path / "enc.env"
    g.write_text('F_TEST="encrypted:BDabc"\n')
    monkeypatch.delenv("F_TEST", raising=False)
    with pytest.raises(ConfigError, match="dotenvx run"):
        api_mod.load_env_file(str(g))
    monkeypatch.setenv("F_TEST", "decrypted")  # already decrypted by dotenvx run
    api_mod.load_env_file(str(g))
