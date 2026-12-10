from __future__ import annotations

import base64
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from waf_assets.certs import cert_covers, encrypt_private_key, explain_create_error, load_certificate, pem_body, pem_certs

NOW = datetime.now(timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(cn, key, issuer_cn, issuer_key, *, san=None, ca=False, start=None, days=365):
    start = start or NOW - timedelta(days=1)
    b = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(issuer_cn)).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(start + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in san]), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def pem(c) -> bytes:
    return c.public_bytes(serialization.Encoding.PEM)


def key_pem(k, fmt=serialization.PrivateFormat.PKCS8, enc=serialization.NoEncryption()) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, fmt, enc)


@pytest.fixture(scope="module")
def pki():
    root_k = ec.generate_private_key(ec.SECP256R1())
    int_k = ec.generate_private_key(ec.SECP256R1())
    leaf_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_leaf_k = ec.generate_private_key(ec.SECP256R1())
    root = make_cert("Test Root", root_k, "Test Root", root_k, ca=True, days=3650)
    inter = make_cert("Test Intermediate", int_k, "Test Root", root_k, ca=True, days=1000)
    leaf = make_cert("www.example.com", leaf_k, "Test Intermediate", int_k, san=["www.example.com", "*.api.example.com"])
    ec_leaf = make_cert("ec.example.com", ec_leaf_k, "Test Intermediate", int_k, san=["ec.example.com"])
    other_k = ec.generate_private_key(ec.SECP256R1())
    other = make_cert("other", other_k, "other", other_k)
    return dict(root=root, inter=inter, leaf=leaf, leaf_k=leaf_k, ec_leaf=ec_leaf, ec_leaf_k=ec_leaf_k, int_k=int_k, other=other, other_k=other_k)


def write(tmp: Path, name: str, data: bytes | str) -> str:
    p = tmp / name
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return str(p)


def entry(tmp: Path, chain: bytes, key: bytes, name="my-cert") -> dict:
    return {"name": name, "cert_pem": write(tmp, "c.pem", chain), "cert_key": write(tmp, "k.pem", key)}


def test_pem_rsa_fullchain_canonical(tmp_path, pki):
    c = load_certificate(entry(tmp_path, pem(pki["leaf"]) + pem(pki["inter"]), key_pem(pki["leaf_k"])))
    assert c.warnings == []
    assert len(pem_certs(c.fullchain)) == 2 and "\r" not in c.fullchain
    assert c.key.startswith("-----BEGIN PRIVATE KEY-----")
    assert c.info.names == ["www.example.com", "*.api.example.com"]
    assert c.leaf == pem_body(pem(pki["leaf"]).decode())
    assert c.cert_file_name == c.key_file_name == "my-cert"


def test_ec_leaf_with_traditional_ec_key(tmp_path, pki):
    k = key_pem(pki["ec_leaf_k"], serialization.PrivateFormat.TraditionalOpenSSL)
    assert b"EC PRIVATE KEY" in k
    params = b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
    c = load_certificate(entry(tmp_path, pem(pki["ec_leaf"]) + pem(pki["inter"]), params + k))
    assert c.key.startswith("-----BEGIN PRIVATE KEY-----")


def test_crlf_and_pkcs1_normalised(tmp_path, pki):
    chain = pem(pki["leaf"]) + pem(pki["inter"])
    a = load_certificate(entry(tmp_path, chain, key_pem(pki["leaf_k"])))
    k1 = key_pem(pki["leaf_k"], serialization.PrivateFormat.TraditionalOpenSSL).replace(b"\n", b"\r\n")
    b = load_certificate(entry(tmp_path, chain.replace(b"\n", b"\r\n"), k1))
    assert (a.fullchain, a.key) == (b.fullchain, b.key)


def test_reversed_chain_reordered_unrelated_dropped(tmp_path, pki):
    good = load_certificate(entry(tmp_path, pem(pki["leaf"]) + pem(pki["inter"]), key_pem(pki["leaf_k"])))
    c = load_certificate(entry(tmp_path, pem(pki["other"]) + pem(pki["inter"]) + pem(pki["leaf"]), key_pem(pki["leaf_k"])))
    assert c.fullchain == good.fullchain
    assert any("reordered" in w for w in c.warnings) and any("not part of the leaf's chain" in w for w in c.warnings)


def _pfx(pki, password: bytes | None, legacy=False) -> bytes:
    if legacy:
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder().key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
               .hmac_hash(hashes.SHA1()).build(password))
    else:
        enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return pkcs12.serialize_key_and_certificates(b"x", pki["leaf_k"], pki["leaf"], [pki["inter"]], enc)


@pytest.mark.parametrize("password,legacy", [(b"s3cret", False), (b"s3cret", True), (None, False)])
def test_pfx_variants_same_as_pem(tmp_path, pki, monkeypatch, password, legacy):
    ref = load_certificate(entry(tmp_path, pem(pki["leaf"]) + pem(pki["inter"]), key_pem(pki["leaf_k"])))
    e = {"name": "my-cert", "cert_pfx": write(tmp_path, "c.pfx", _pfx(pki, password, legacy))}
    if password:
        monkeypatch.setenv("PFX_PW_TEST", password.decode())
        e["pfx_password_env"] = "PFX_PW_TEST"
    c = load_certificate(e)
    assert (c.fullchain, c.key, c.cert_file_name) == (ref.fullchain, ref.key, "my-cert")


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl CLI not available")
def test_pfx_made_by_openssl_legacy(tmp_path, pki, monkeypatch):
    chain = write(tmp_path, "chain.pem", pem(pki["leaf"]) + pem(pki["inter"]))
    key = write(tmp_path, "key.pem", key_pem(pki["leaf_k"]))
    out = tmp_path / "legacy.pfx"
    r = subprocess.run(["openssl", "pkcs12", "-export", "-legacy", "-in", chain, "-inkey", key, "-out", str(out), "-passout", "pass:pw"], capture_output=True)
    if r.returncode != 0:
        pytest.skip("openssl without -legacy support")
    monkeypatch.setenv("PFX_PW_TEST", "pw")
    c = load_certificate({"name": "n", "cert_pfx": str(out), "pfx_password_env": "PFX_PW_TEST"})
    assert len(pem_certs(c.fullchain)) == 2


def test_warnings_leaf_only_self_signed_expiring(tmp_path, pki):
    c = load_certificate(entry(tmp_path, pem(pki["leaf"]), key_pem(pki["leaf_k"])))
    assert any("no intermediate" in w for w in c.warnings)
    c = load_certificate(entry(tmp_path, pem(pki["other"]), key_pem(pki["other_k"])))
    assert any("self-signed" in w for w in c.warnings)
    k = ec.generate_private_key(ec.SECP256R1())
    soon = make_cert("s.example.com", k, "Test Intermediate", pki["int_k"], san=["s.example.com"], start=NOW - timedelta(days=80), days=90)
    c = load_certificate(entry(tmp_path, pem(soon) + pem(pki["inter"]), key_pem(k)))
    assert any("expires in" in w for w in c.warnings)


def test_rejects(tmp_path, pki):
    with pytest.raises(ValueError, match="does not match"):
        load_certificate(entry(tmp_path, pem(pki["leaf"]), key_pem(pki["other_k"])))
    k = ec.generate_private_key(ec.SECP256R1())
    old = make_cert("o.example.com", k, "o", k, start=NOW - timedelta(days=100), days=10)
    with pytest.raises(ValueError, match="expired"):
        load_certificate(entry(tmp_path, pem(old), key_pem(k)))
    with pytest.raises(ValueError, match="passphrase"):
        load_certificate(entry(tmp_path, pem(pki["leaf"]), key_pem(pki["leaf_k"], enc=serialization.BestAvailableEncryption(b"pw"))))
    with pytest.raises(ValueError, match="no PEM certificate"):
        load_certificate(entry(tmp_path, b"nothing", key_pem(pki["leaf_k"])))
    with pytest.raises(ValueError, match="no PEM private key"):
        load_certificate(entry(tmp_path, pem(pki["leaf"]), b"nothing"))
    with pytest.raises(ValueError, match="cert_pem \\+ cert_key"):
        load_certificate({"name": "x"})
    with pytest.raises(ValueError, match="without `name`"):
        load_certificate({"cert_pem": "a", "cert_key": "b"})


def test_rejects_pfx(tmp_path, pki, monkeypatch):
    p = write(tmp_path, "c.pfx", _pfx(pki, b"right"))
    monkeypatch.setenv("PFX_PW_TEST", "wrong")
    with pytest.raises(ValueError, match="cannot open the PFX"):
        load_certificate({"name": "n", "cert_pfx": p, "pfx_password_env": "PFX_PW_TEST"})
    monkeypatch.delenv("PFX_PW_TEST")
    with pytest.raises(ValueError, match="is not set"):
        load_certificate({"name": "n", "cert_pfx": p, "pfx_password_env": "PFX_PW_TEST"})


def test_cert_covers():
    names = ["www.example.com", "*.api.example.com"]
    assert cert_covers(names, "WWW.example.com.")
    assert cert_covers(names, "v1.api.example.com")
    assert not cert_covers(names, "api.example.com")
    assert not cert_covers(names, "a.b.api.example.com")
    assert not cert_covers(names, "example.com")


def test_encrypt_private_key_roundtrip():
    rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = rsa_k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    secret = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"
    data, wrapped = encrypt_private_key(secret, pub)
    aes = rsa_k.decrypt(base64.b64decode(wrapped), asym_padding.OAEP(mgf=asym_padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    assert len(aes) == 32
    iv = base64.b64decode(data[:24])  # 16 bytes -> 24 base64 chars
    ct = base64.b64decode(data[24:])
    dec = Cipher(algorithms.AES(aes), modes.CBC(iv)).decryptor()
    unpad = padding.PKCS7(128).unpadder()
    assert (unpad.update(dec.update(ct) + dec.finalize()) + unpad.finalize()).decode() == secret


def test_encrypt_accepts_bare_base64_public_key():
    rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = rsa_k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    data, wrapped = encrypt_private_key("k", base64.b64encode(der).decode())
    assert len(rsa_k.decrypt(base64.b64decode(wrapped), asym_padding.OAEP(mgf=asym_padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))) == 32


def test_unreadable_pfx_file_is_a_value_error(tmp_path):
    with pytest.raises(ValueError, match="cannot read"):
        load_certificate({"name": "n", "cert_pfx": str(tmp_path / "missing.pfx")})
    with pytest.raises(ValueError, match="cannot open the PFX"):
        load_certificate({"name": "n", "cert_pfx": write(tmp_path, "junk.pfx", b"junk")})


def test_explain_create_error():
    assert "must be unique" in explain_create_error("c", "Custom object with name 'c' already exist")
    assert "already on the platform" in explain_create_error("c", "This certificate is already assigned to x")
    assert explain_create_error("c", "other") == "other"
