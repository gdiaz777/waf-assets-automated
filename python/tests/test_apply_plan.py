from __future__ import annotations

from datetime import datetime, timezone

import pytest

from waf_assets.api import ConfigError
from waf_assets.apply import asset_hostnames, describe
from waf_assets.certs import PlatformCert, plan_apply
from waf_assets.upload import validate_certificates_config

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
FUTURE = "2027-06-01T00:00:00.000"


def cert(cid, name, san, domains=(), type_="BYOC", status="ISSUED", exp=FUTURE):
    return PlatformCert(cid, type_, name, list(domains), list(san), [{"region": "eu-west-1", "status": status, "expirationDate": exp}])


OLD = cert("id-old", "web-2026", ["www.example.com"], ["www.example.com"])
NEW = cert("id-new", "web-2027", ["www.example.com", "*.example.com"])
PORTAL = cert("id-portal", "fullchain.pem_10-Dec-2026_10:00:00", ["api.example.com"])
CPM = cert("id-cpm", None, ["shop.example.com"], ["shop.example.com"], type_="CPManaged")
EXPIRED = cert("id-exp", "expired", ["*.example.com"], exp="2026-01-01T00:00:00")
PENDING = cert("id-pend", "pending", ["*.example.com"], status="PENDING")
DUP1 = cert("id-d1", "dup", ["*.example.com"])
DUP2 = cert("id-d2", "dup", ["*.example.com"])
ODD = cert("id-odd", "odd-date", ["*.example.com"], exp="next tuesday")
EXP_FRAC = cert("id-ef", "expired-frac", ["*.example.com"], exp="2026-11-01T10:00:00.12345Z")
PLATFORM = [OLD, NEW, PORTAL, CPM, EXPIRED, PENDING, DUP1, DUP2, ODD, EXP_FRAC]
DOMAINS = {"www.example.com", "api.example.com", "shop.example.com", "a.example.com"}


def plan(raw, domains=DOMAINS):
    return plan_apply(raw, PLATFORM, domains, NOW)


def test_link_by_name_replacing_current():
    [a] = plan([{"domain": "www.example.com", "certificate": "web-2027"}])
    assert a.kind == "link" and a.cert is NEW and a.replaces == [OLD]
    assert 'replaces "web-2026"' in describe(a)


def test_link_by_id_domain_normalised():
    [a] = plan([{"domain": "A.Example.COM.", "certificate_id": "id-new"}])
    assert a.kind == "link" and a.domain == "a.example.com" and a.replaces == []


def test_already_linked_skip():
    [a] = plan([{"domain": "www.example.com", "certificate": "web-2026"}])
    assert a.kind == "skip"


def test_portal_uploaded_name_works():
    [a] = plan([{"domain": "api.example.com", "certificate": "fullchain.pem_10-Dec-2026_10:00:00"}])
    assert a.kind == "link"


@pytest.mark.parametrize("e,msg", [
    ({"certificate": "web-2027"}, "domain is required"),
    ({"domain": "https://www.example.com", "certificate": "web-2027"}, "not a URL"),
    ({"domain": "bad_host", "certificate": "web-2027"}, "not a valid hostname"),
    ({"domain": "www.example.com"}, "exactly one"),
    ({"domain": "www.example.com", "certificate": "web-2027", "certificate_id": "id-new"}, "exactly one"),
    ({"domain": "nope.example.com", "certificate": "web-2027"}, "not a domain of any asset"),
    ({"domain": "www.example.com", "certificate": "WEB-2027"}, 'did you mean "web-2027"'),
    ({"domain": "www.example.com", "certificate": "missing"}, "no certificate named"),
    ({"domain": "www.example.com", "certificate_id": "zzz"}, "no certificate with id"),
    ({"domain": "a.example.com", "certificate": "dup"}, "use certificate_id"),
    ({"domain": "shop.example.com", "certificate_id": "id-cpm"}, "CPManaged"),
    ({"domain": "api.example.com", "certificate": "web-2026"}, "does not cover"),
    ({"domain": "a.example.com", "certificate": "expired"}, "expired on 2026-01-01"),
    ({"domain": "a.example.com", "certificate": "pending"}, "not ISSUED"),
    ({"domain": "a.example.com", "certificate": "odd-date"}, "cannot read its expiry date"),
    ({"domain": "a.example.com", "certificate": "expired-frac"}, "expired on 2026-11-01"),
])
def test_unfavourable_cases_are_errors(e, msg):
    [a] = plan([e])
    assert a.kind == "error" and msg in a.reason, a.reason


def test_same_domain_twice():
    p = plan([{"domain": "a.example.com", "certificate": "web-2027"}, {"domain": "a.example.com", "certificate": "web-2027"},
              {"domain": "api.example.com", "certificate_id": "id-portal"}])
    assert [a.kind for a in p] == ["link", "error", "link"]


def test_without_asset_list_domain_check_skipped():
    [a] = plan([{"domain": "nope.example.com", "certificate": "web-2027"}], domains=None)
    assert a.kind == "link"


def test_replaced_cert_without_name_shows_id():
    platform = [NEW, cert("id-cpm-www", None, ["www.example.com"], ["www.example.com"], type_="CPManaged")]
    [a] = plan_apply([{"domain": "www.example.com", "certificate": "web-2027"}], platform, None, NOW)
    assert 'replaces "id-cpm-www"' in describe(a)


def test_apply_not_a_list():
    [a] = plan({"x": 1})
    assert a.kind == "error"


def test_asset_hostnames():
    assert asset_hostnames(["https://WWW.example.com:8443/app", "not a url"]) == {"www.example.com"}


def test_validate_certificates_config():
    assert len(validate_certificates_config({"certificates": [{"name": "a"}, {"name": "b"}]})) == 2
    for bad in ({"certificates": [{"name": "a"}], "apply": []}, {"urls": []}, {"certificates": []}, {"certificates": [{"name": "a"}, {"name": "a"}]}):
        with pytest.raises(ConfigError):
            validate_certificates_config(bad)
