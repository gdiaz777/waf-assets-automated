"""End-to-end runs of each command against the fake API (no network)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from waf_assets import apply, deploy, enforce, upload
from waf_assets.cli import main

PROFILE = {"getProfiles": [{"id": "pid", "name": "prof", "profileType": "AppSecSaaS", "region": "eu-west-1"}]}
CONF = 'configuration:\n  profile: "prof"\n  region: "eu-west-1"\n'


def base(api, draft=0):
    state = {"draft": draft}
    api.on("ConfigProfiles", PROFILE)
    api.on("sessionStatus", lambda _v: {"sessionStatus": {"numberOfChanges": state["draft"]}})
    api.on("getUnenforcedPublishedSessions", {"getUnenforcedPublishedSessions": []})
    api.on("asyncPublishChanges", {"asyncPublishChanges": "pub"})
    api.on("enforcePolicy", {"enforcePolicy": {"id": "enf", "status": "Created"}})
    api.on("Task", lambda v: {"getTask": {"id": v["id"], "type": "x", "status": "Succeeded"}})
    api.on("discardChanges", {"discardChanges": True})
    api.on("WafAssetsDetails", {"getWafAssets": {"assets": [
        {"id": "a1", "name": "existing", "assetType": "WebApplication", "URLs": [{"id": "u", "URL": "https://www.example.com"}], "upstreamURL": "https://up", "proxySetting": []},
    ]}})
    return state


def test_deploy_dry_run_changes_nothing(api, make_client, tmp_path):
    base(api)
    f = tmp_path / "assets.yaml"
    f.write_text(CONF + 'assets:\n  - name: "new"\n    domain: "https://new.example.com"\n    owncertificate: false\n    upstream: "https://up"\n')
    assert deploy.run(dry_run=True, no_enforce=False, config_path=str(f), client=make_client()) == 0
    assert not {"newAssetByWizard", "asyncPublishChanges"} & set(api.ops())


def test_deploy_creates_sets_host_publishes_once(api, make_client, tmp_path):
    state = base(api)

    def wizard(v):
        state["draft"] += 1
        return {"newAssetByWizard": {"id": "new-id", "name": v["assetInput"]["name"]}}

    api.on("validateName", {"validateName": True})
    api.on("newAssetByWizard", wizard)
    api.on("updateWebApplicationProxySetting", {"updateWebApplicationProxySetting": True})
    f = tmp_path / "assets.yaml"
    f.write_text(CONF + "assets:\n"
                 '  - {name: "new", domain: "https://new.example.com", owncertificate: true, upstream: "https://up", host: "h.internal"}\n'
                 '  - {name: "existing", domain: "https://www.example.com", owncertificate: true, upstream: "https://up"}\n'
                 '  - {name: "thief", domain: "https://WWW.example.com/", owncertificate: true, upstream: "https://up"}\n')
    assert deploy.run(dry_run=False, no_enforce=False, config_path=str(f), client=make_client()) == 1  # the conflict
    ops = api.ops()
    assert ops.count("newAssetByWizard") == 1 and ops.count("asyncPublishChanges") == 1 and ops.count("enforcePolicy") == 1
    upd = next(v for o, v in api.calls if o == "updateWebApplicationProxySetting")
    assert upd["id"] == "new-id" and {"key": "setHeader", "value": "Host:h.internal"} in upd["addProxySettingItems"]


def test_deploy_failed_call_leaving_residue_discards_and_does_not_publish(api, make_client, tmp_path):
    state = base(api)

    def wizard(_v):
        state["draft"] += 1
        return httpx.Response(200, json={"errors": [{"message": "This is embarrassing"}]})

    api.on("validateName", {"validateName": True})
    api.on("newAssetByWizard", wizard)
    f = tmp_path / "assets.yaml"
    f.write_text(CONF + 'assets:\n  - {name: "new", domain: "https://new.example.com", owncertificate: true, upstream: "https://up"}\n')
    assert deploy.run(dry_run=False, no_enforce=False, config_path=str(f), client=make_client()) == 1
    assert "asyncPublishChanges" not in api.ops() and "discardChanges" in api.ops()


def _platform(api, linked=()):
    api.on("listSaasCertificates", lambda v: {"listSaasCertificates": [] if v["paging"]["offset"] else [
        {"certificateId": "c-new", "certificateType": "BYOC", "certificateFileName": "web-2027", "domains": list(linked), "SAN": ["www.example.com"],
         "certificates": [{"region": "eu-west-1", "status": "ISSUED", "expirationDate": "2099-01-01T00:00:00"}]},
    ]})


def test_apply_links_then_publishes(api, make_client, tmp_path):
    state = base(api)
    _platform(api)

    def link(v):
        state["draft"] += 1
        return {"linkSaasCertificate": True}

    api.on("linkSaasCertificate", link)
    f = tmp_path / "apply.yaml"
    f.write_text(CONF + 'apply:\n  - {domain: "www.example.com", certificate: "web-2027"}\n')
    assert apply.run(dry_run=False, no_enforce=False, config_path=str(f), client=make_client()) == 0
    assert ("linkSaasCertificate", {"domain": "www.example.com", "certificateId": "c-new"}) in api.calls
    assert "enforcePolicy" in api.ops()


def test_apply_rerun_is_idempotent(api, make_client, tmp_path):
    base(api)
    _platform(api, linked=["www.example.com"])
    f = tmp_path / "apply.yaml"
    f.write_text(CONF + 'apply:\n  - {domain: "www.example.com", certificate: "web-2027"}\n')
    assert apply.run(dry_run=False, no_enforce=False, config_path=str(f), client=make_client()) == 0
    assert not {"linkSaasCertificate", "asyncPublishChanges", "enforcePolicy"} & set(api.ops())


def test_apply_errors_never_sent(api, make_client, tmp_path):
    base(api)
    _platform(api)
    f = tmp_path / "apply.yaml"
    f.write_text(CONF + 'apply:\n  - {domain: "www.example.com", certificate: "unknown"}\n')
    assert apply.run(dry_run=False, no_enforce=False, config_path=str(f), client=make_client()) == 1
    assert "linkSaasCertificate" not in api.ops()


def _self_signed(tmp_path):
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "www.example.com")])
    now = datetime.now(timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=90))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("www.example.com")]), critical=False).sign(k, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def test_upload_creates_with_yaml_name_and_no_enforce(api, make_client, tmp_path):
    state = base(api)
    _self_signed(tmp_path)
    rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = rsa_k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    api.on("listSaasCertificates", {"listSaasCertificates": []})
    api.on("PublicKey", {"getPublicKey": pub})

    def create(_v):
        state["draft"] += 1
        return {"createSaasCertificate": {"certificateId": "new-cert"}}

    api.on("createSaasCertificate", create)
    f = tmp_path / "certificates.yaml"
    f.write_text(CONF + f'certificates:\n  - {{name: "web-2027", domain: "www.example.com", cert_pem: "{tmp_path}/c.pem", cert_key: "{tmp_path}/k.pem"}}\n')
    assert upload.run(no_enforce=True, config_path=str(f), client=make_client()) == 0
    inp = next(v for o, v in api.calls if o == "createSaasCertificate")["certificateInput"]
    assert inp["certFileName"] == inp["keyFileName"] == "web-2027" and inp["certificateType"] == "BYOC" and inp["regions"] == ["eu-west-1"]
    assert "BEGIN PRIVATE KEY" not in str(inp)  # the key only travels encrypted
    assert "asyncPublishChanges" not in api.ops()


def test_upload_name_taken_is_explained(api, make_client, tmp_path, capsys):
    base(api)
    _self_signed(tmp_path)
    rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    api.on("listSaasCertificates", {"listSaasCertificates": []})
    api.on("PublicKey", {"getPublicKey": rsa_k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()})
    api.on("createSaasCertificate", httpx.Response(200, json={"errors": [{"message": "Custom object with name 'web' already exist"}]}))
    f = tmp_path / "certificates.yaml"
    f.write_text(CONF + f'certificates:\n  - {{name: "web", domain: "www.example.com", cert_pem: "{tmp_path}/c.pem", cert_key: "{tmp_path}/k.pem"}}\n')
    assert upload.run(no_enforce=False, config_path=str(f), client=make_client()) == 1
    assert "must be unique" in capsys.readouterr().err


def test_upload_one_bad_entry_does_not_stop_the_batch(api, make_client, tmp_path):
    state = base(api)
    _self_signed(tmp_path)
    rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    api.on("listSaasCertificates", {"listSaasCertificates": []})
    api.on("PublicKey", {"getPublicKey": rsa_k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()})

    def create(_v):
        state["draft"] += 1
        return {"createSaasCertificate": {"certificateId": "c1"}}

    api.on("createSaasCertificate", create)
    f = tmp_path / "certificates.yaml"
    f.write_text(CONF + "certificates:\n"
                 f'  - {{name: "good", domain: "www.example.com", cert_pem: "{tmp_path}/c.pem", cert_key: "{tmp_path}/k.pem"}}\n'
                 f'  - {{name: "bad", domain: "www.example.com", cert_pfx: "{tmp_path}/missing.pfx"}}\n')
    assert upload.run(no_enforce=False, config_path=str(f), client=make_client()) == 1
    assert api.ops().count("createSaasCertificate") == 1 and "enforcePolicy" in api.ops()


def test_enforce_status(api, make_client):
    base(api, draft=3)
    assert enforce.run(force=False, status_only=True, client=make_client()) == 0
    assert "asyncPublishChanges" not in api.ops()


def test_cli_config_errors_exit_2(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for k in ("WAFAUTHURL", "WAFKEY", "WAFSECRET"):
        monkeypatch.delenv(k, raising=False)
    assert main(["deploy"]) == 2  # assets.yaml missing
    (tmp_path / "certificates.yaml").write_text(CONF + "certificates: []\n")
    assert main(["upload"]) == 2
    assert main(["enforce", "--status"]) == 2  # credentials missing
    assert main(["deploy", "--bogus"]) == 2
    assert main(["--env-file", "nope.env", "enforce", "--status"]) == 2
