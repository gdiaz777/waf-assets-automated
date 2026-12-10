from __future__ import annotations

import pytest

from waf_assets.api import Profile, ProxySetting, WebAsset
from waf_assets.deploy import DesiredAsset, build_plan, current_host, host_header_items, normalize_url, validate_assets, wizard_variables


@pytest.mark.parametrize("raw,out", [
    ("https://WWW.Example.com/", "https://www.example.com"),
    ("  https://www.example.com  ", "https://www.example.com"),
    ("https://www.example.com:443/", "https://www.example.com"),
    ("http://www.example.com:80", "http://www.example.com"),
    ("https://www.example.com:8443/app/", "https://www.example.com:8443/app"),
    ("HTTPS://a.example.com/Path", "https://a.example.com/Path"),
    ("http://10.0.0.1:8080", "http://10.0.0.1:8080"),
])
def test_normalize_url(raw, out):
    assert normalize_url(raw, "domain") == out


@pytest.mark.parametrize("raw,msg", [
    ("www.example.com", "not a valid URL"),
    ("ftp://www.example.com", "scheme must be http"),
    ("https://user:pw@www.example.com", "credentials"),
    ("https://www.example.com/?a=1", "query string"),
    ("https://www.example.com/#x", "query string"),
    ("https://www.example.com:99999", "not a valid URL"),
    ("https://bad host.com", "not a valid URL"),
    ("https://", "missing host"),
])
def test_normalize_url_rejects(raw, msg):
    with pytest.raises(ValueError, match=msg):
        normalize_url(raw, "domain")


def test_validate_assets_valid_forms():
    assets, errors = validate_assets([
        {"name": "a", "domain": "https://a.example.com, https://A.example.com/", "owncertificate": True, "upstream": "https://up.example.com/"},
        {"name": "b", "domain": ["https://b.example.com"], "owncertificate": False, "upstream": "http://10.0.0.1:8080", "host": "b.internal"},
    ])
    assert errors == []
    assert assets[0].urls == ["https://a.example.com"] and assets[0].own_certificate
    assert assets[1].host == "b.internal" and assets[1].upstream == "http://10.0.0.1:8080"


def test_validate_assets_invalid_entries_reported_and_skipped():
    assets, errors = validate_assets([
        "not a mapping",
        {"domain": "https://x.example.com", "owncertificate": True, "upstream": "https://u"},
        {"name": "c", "owncertificate": True, "upstream": "https://u"},
        {"name": "d", "domain": "https://d.example.com", "owncertificate": "yes", "upstream": "https://u"},
        {"name": "e", "domain": "https://e.example.com", "owncertificate": True},
        {"name": "f", "domain": "https://f.example.com", "owncertificate": True, "upstream": "https://u", "host": "https://bad/"},
        {"name": "ok", "domain": "https://ok.example.com", "owncertificate": True, "upstream": "https://u"},
        {"name": "ok", "domain": "https://ok2.example.com", "owncertificate": True, "upstream": "https://u"},
        {"name": "g", "domain": "https://ok.example.com", "owncertificate": True, "upstream": "https://u"},
    ])
    assert [a.name for a in assets] == ["ok"]
    joined = "\n".join(errors)
    for m in ("must be a mapping", "name is required", "domain is required", "owncertificate must be", "upstream is required",
              "must be a hostname", "duplicate name", 'also used by asset "ok"'):
        assert m in joined
    assert len(errors) == 8


def test_validate_assets_empty():
    assert validate_assets([]) == ([], ["assets: must be a non-empty list"])
    assert validate_assets(None)[1]


def _asset(name, urls, upstream="https://up", ps=()):
    return WebAsset("id-" + name, name, "WebApplication", urls, upstream, list(ps))


def test_current_host():
    assert current_host(_asset("a", [], ps=[ProxySetting("1", "isSetHeader", "true"), ProxySetting("2", "setHeader", "Host: h.example.com")])) == "h.example.com"
    assert current_host(_asset("a", [], ps=[ProxySetting("1", "isSetHeader", "false"), ProxySetting("2", "setHeader", "Host:h")])) is None
    assert current_host(_asset("a", [])) is None


def test_build_plan():
    existing = [
        _asset("same", ["https://same.example.com/"], "https://up/"),
        _asset("drift", ["https://drift.example.com"], "https://other"),
        _asset("hosted", ["https://hosted.example.com"], ps=[ProxySetting("1", "isSetHeader", "true"), ProxySetting("2", "setHeader", "Host:old")]),
        _asset("owner", ["https://taken.example.com"]),
    ]
    desired = [
        DesiredAsset("new", ["https://new.example.com"], True, "https://up"),
        DesiredAsset("same", ["https://same.example.com"], True, "https://up"),
        DesiredAsset("drift", ["https://drift.example.com", "https://extra.example.com"], True, "https://up"),
        DesiredAsset("hosted", ["https://hosted.example.com"], True, "https://up", host="new"),
        DesiredAsset("thief", ["https://TAKEN.example.com"], False, "https://up"),
    ]
    p = build_plan(desired, existing)
    assert [a.kind for a in p] == ["create", "skip", "skip", "host-update", "conflict"]
    assert p[1].notes == []
    assert any("extra.example.com" in n for n in p[2].notes) and any("upstream differs" in n for n in p[2].notes)
    assert 'belongs to asset "owner"' in p[4].reason


def test_host_header_items():
    add, upd = host_header_items([], "h")
    assert add == [{"key": "isSetHeader", "value": "true"}, {"key": "setHeader", "value": "Host:h"}] and upd == []
    add, upd = host_header_items([ProxySetting("1", "isSetHeader", "false"), ProxySetting("2", "setHeader", "host:old")], "h")
    assert add == [] and upd == [{"id": "1", "key": "isSetHeader", "value": "true"}, {"id": "2", "key": "setHeader", "value": "Host:h"}]


def test_wizard_payload():
    v = wizard_variables(DesiredAsset("n", ["https://n.example.com"], False, "https://up"), Profile("pid", "prof", "eu-west-1"))
    assert v["assetInput"]["deployCertificateManually"] is False
    assert v["profileInput"] == {"name": "prof", "id": "pid", "profileType": "AppSecSaaS", "region": "eu-west-1", "saasCertificateType": "CPManaged",
                                 "isWildcard": False, "managedByNginx": False, "profileManagedBy": None}
    assert [p["practiceType"] for p in v["practiceInput"]] == ["WebApplication", "APIProtection"]
    assert v["assetInput"]["sourceIdentifiers"] == [{"sourceIdentifier": "XForwardedFor", "values": []}]


# Same outputs as the WHATWG URL parser (checked against Deno's `new URL`).
@pytest.mark.parametrize("raw,out", [
    ("https://my_app.example.com", "https://my_app.example.com"),
    ("https://bücher.example", "https://xn--bcher-kva.example"),
    ("https://example.com/a/../b", "https://example.com/b"),
    ("https://example.com/a/./b/.", "https://example.com/a/b"),
    ("https://example.com/a/..", "https://example.com"),
    ("https://example.com/?", "https://example.com"),
    ("https://example.com/#", "https://example.com"),
    ("https://[::1]:8080/x", "https://[::1]:8080/x"),
    ("https:example.com", "https://example.com"),
    ("http:/example.com", "http://example.com"),
])
def test_normalize_url_whatwg_parity(raw, out):
    assert normalize_url(raw, "domain") == out
