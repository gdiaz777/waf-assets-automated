"""Certificate code shared by the upload and apply commands.

- Local material: load PEM/PFX, validate and normalise it (with the
  ``cryptography`` library, no openssl binary needed).
- Hybrid AES-CBC + RSA-OAEP encryption of the private key.
- Certificate API calls (createSaasCertificate, linkSaasCertificate,
  listSaasCertificates, getFile, getPublicKey).
- ``plan_apply()``: pure function that turns apply.yaml entries plus the
  certificates on the platform into link / skip / error actions.

A certificate's NAME on the platform (certificateFileName, the name shown in the
portal) is unique: the backend refuses a second certificate with an existing
name. Upload sets it from the YAML ``name``; apply looks it up.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from .api import WafApiError, WafClient

PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----")
PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----"
)

# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    names: list[str]  # SAN DNS names (CN if there is no SAN), lower case


@dataclass
class LoadedCert:
    fullchain: str       # leaf + intermediates, PEM
    leaf: str            # leaf only, base64 body (to find it on the platform)
    key: str             # private key, PKCS#8 PEM
    cert_file_name: str  # name shown in the portal (= entry name)
    key_file_name: str
    info: CertInfo
    warnings: list[str] = field(default_factory=list)


@dataclass
class PlatformCert:
    certificate_id: str
    certificate_type: str            # "BYOC" | "CPManaged"
    name: str | None = None          # certificateFileName = name shown in the portal
    domains: list[str] = field(default_factory=list)
    san: list[str] = field(default_factory=list)
    regions: list[dict] = field(default_factory=list)  # [{region, status, expirationDate}]
    file_id: str | None = None

    @staticmethod
    def from_api(c: dict) -> PlatformCert:
        return PlatformCert(
            certificate_id=c["certificateId"],
            certificate_type=c.get("certificateType") or "",
            name=c.get("certificateFileName"),
            domains=[d.lower() for d in c.get("domains") or []],
            san=[n.lower() for n in c.get("SAN") or []],
            regions=c.get("certificates") or [],
            file_id=(c.get("certificateFile") or {}).get("id"),
        )


# ---------------------------------------------------------------------------
# Certificate material
# ---------------------------------------------------------------------------


def pem_certs(text: str) -> list[str]:
    return PEM_CERT_RE.findall(text)


def pem_body(pem: str) -> str:
    """Base64 body of a PEM block without headers or whitespace: a stable key
    to compare a local certificate with the copy stored on the platform."""
    return re.sub(r"\s+", "", re.sub(r"-----(BEGIN|END) [A-Z ]+-----", "", pem))


def cert_covers(names: list[str], domain: str) -> bool:
    """True if one of the names covers ``domain`` (exact, or a wildcard
    matching exactly one label, as TLS clients do)."""
    d = domain.lower().rstrip(".")
    for n in names:
        n = n.lower()
        if n == d:
            return True
        if n.startswith("*."):
            suffix = n[1:]  # ".example.com"
            if d.endswith(suffix):
                label = d[: len(d) - len(suffix)]
                if label and "." not in label:
                    return True
    return False


def _name_str(name: x509.Name) -> str:
    return name.rfc4514_string()


def _cert_info(cert: x509.Certificate) -> CertInfo:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        names = []
    if not names:
        cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cns:
            names = [str(cns[0].value).lower()]
    return CertInfo(
        subject=_name_str(cert.subject),
        issuer=_name_str(cert.issuer),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        names=names,
    )


def _spki(public_key: Any) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _key_pem(key: Any) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def prepare_material(certs: list[x509.Certificate], key: Any, source: str, now: datetime | None = None) -> dict:
    """Local pre-flight + normalisation. The backend does NOT catch most of
    these: it accepts self-signed certificates and keys that do not match, and
    answers an expired certificate with an opaque "This is embarrassing".

    - The leaf is the certificate whose public key matches the private key,
      wherever it is in the file; the chain is rebuilt leaf -> issuer -> ...,
      so a fullchain in the wrong order still works. Unrelated certs are dropped.
    - Output is canonical: PEM with LF line endings, key in PKCS#8.

    Raises ValueError on blocking problems; returns warnings for the rest."""
    now = now or datetime.now(timezone.utc)
    if not certs:
        raise ValueError(f"{source}: no PEM certificate found")
    key_pub = _spki(key.public_key())
    leaf_idx = next((i for i, c in enumerate(certs) if _spki(c.public_key()) == key_pub), -1)
    if leaf_idx < 0:
        raise ValueError(f"{source}: the private key does not match any certificate in the file")

    warnings: list[str] = []
    chain = [certs[leaf_idx]]
    rest = [c for i, c in enumerate(certs) if i != leaf_idx]
    while True:
        cur = chain[-1]
        if cur.subject == cur.issuer:
            break  # reached a root
        nxt = next((c for c in rest if c.subject == cur.issuer), None)
        if nxt is None:
            break
        chain.append(nxt)
        rest.remove(nxt)
    if rest:
        warnings.append(f"{source}: {len(rest)} certificate(s) not part of the leaf's chain — ignored")
    if any(c is not certs[i] for i, c in enumerate(chain)):
        warnings.append(f"{source}: certificates were not in leaf → intermediate order — reordered")

    info = _cert_info(chain[0])
    if info.not_after <= now:
        raise ValueError(f"{source}: certificate expired on {info.not_after.isoformat()}")
    if info.not_before > now:
        raise ValueError(f"{source}: certificate not valid until {info.not_before.isoformat()}")
    self_signed = chain[0].subject == chain[0].issuer
    if self_signed:
        warnings.append(f"{source}: self-signed certificate ({info.subject}) — browsers will not trust it")
    if len(chain) == 1 and not self_signed:
        warnings.append(f"{source}: no intermediate certificates — clients may fail to build the chain; use the fullchain")
    days = (info.not_after - now).days
    if days < 30:
        warnings.append(f"{source}: certificate expires in {days} days")

    fullchain = "".join(_cert_pem(c) for c in chain)
    return {"fullchain": fullchain, "leaf": pem_body(_cert_pem(chain[0])), "key": _key_pem(key), "info": info, "warnings": warnings}


def _load_pem_key(key_text: str, source: str) -> Any:
    m = PEM_KEY_RE.search(key_text)
    if not m:
        raise ValueError(f"{source}: no PEM private key found")
    if "ENCRYPTED" in m.group(0) or "Proc-Type: 4,ENCRYPTED" in key_text:
        raise ValueError(f"{source}: the private key must not have a passphrase")
    try:
        return serialization.load_pem_private_key(m.group(0).encode(), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
        raise ValueError(f"{source}: unreadable private key: {e}") from None


def _load_pem_certs(text: str, source: str) -> list[x509.Certificate]:
    out = []
    for block in pem_certs(text.replace("\r", "")):
        try:
            out.append(x509.load_pem_x509_certificate(block.encode()))
        except ValueError as e:
            raise ValueError(f"{source}: unreadable certificate: {e}") from None
    return out


def read_pfx(path: str, password: str) -> tuple[list[x509.Certificate], Any]:
    """Leaf + CA chain + key from a PFX/P12. Modern (AES) and legacy
    (3DES/RC2) files are both supported by the cryptography library."""
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        raise ValueError(f"cannot read {path}: {e.strerror or e}") from None
    last_err: Exception | None = None
    # An empty password can be encoded either way depending on the tool.
    for pw in ([password.encode()] if password else [None, b""]):
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, pw)
            break
        except (ValueError, TypeError, UnsupportedAlgorithm) as e:
            last_err = e
    else:
        raise ValueError(f"{path}: cannot open the PFX (wrong password or unsupported format): {last_err}")
    if cert is None:
        raise ValueError(f"{path}: no certificate found in the PFX")
    if key is None:
        raise ValueError(f"{path}: no private key found in the PFX")
    return [cert, *(extra or [])], key


def load_certificate(entry: dict, now: datetime | None = None) -> LoadedCert:
    """Loads one ``certificates:`` entry from disk, normalised to PEM. The
    certificate is shown in the portal under ``entry["name"]`` (sent as
    certFileName/keyFileName), so the YAML name is also the display name."""
    name = str(entry.get("name") or "").strip()
    if not name:
        raise ValueError("certificate entry without `name` (it is the name shown in the portal)")
    if entry.get("cert_pfx"):
        env = entry.get("pfx_password_env")
        password = os.environ.get(env, "") if env else ""
        if env and not password:
            raise ValueError(f"env var {env} (PFX password) is not set")
        certs, key = read_pfx(entry["cert_pfx"], password)
        m = prepare_material(certs, key, entry["cert_pfx"], now)
    else:
        if not entry.get("cert_pem") or not entry.get("cert_key"):
            raise ValueError(f'certificate "{name}" needs cert_pem + cert_key, or cert_pfx')
        try:
            cert_text = Path(entry["cert_pem"]).read_text(encoding="utf-8")
            key_text = Path(entry["cert_key"]).read_text(encoding="utf-8")
        except OSError as e:
            raise ValueError(f"cannot read {e.filename}: {e.strerror}") from None
        key = _load_pem_key(key_text, entry["cert_key"])
        certs = _load_pem_certs(cert_text, entry["cert_pem"])
        m = prepare_material(certs, key, entry["cert_pem"], now)
    return LoadedCert(m["fullchain"], m["leaf"], m["key"], name, name, m["info"], m["warnings"])


# ---------------------------------------------------------------------------
# Encryption + certificate API
# ---------------------------------------------------------------------------

_Q_PUBLIC_KEY = "query PublicKey($sensitiveFieldName: String!, $profileId: ID!, $region: String!) {\n  getPublicKey(\n    sensitiveFieldName: $sensitiveFieldName\n    profileId: $profileId\n    region: $region\n  )\n}\n"
_M_CREATE = "mutation createSaasCertificate($certificateInput: CreateCertificateInput!) {\n  createSaasCertificate(certificateInput: $certificateInput) {\n    certificateId\n    __typename\n  }\n}\n"
_M_LINK = "mutation linkSaasCertificate($domain: String!, $certificateId: ID!) {\n  linkSaasCertificate(domain: $domain, certificateId: $certificateId)\n}\n"
_Q_LIST_BY_DOMAIN = "query listSaasCertificates($filters: CertificateFilter, $paging: Paging) {\n  listSaasCertificates(filters: $filters, paging: $paging) {\n    certificateId\n    domains\n    certificateType\n    isWildcard\n    nickname\n    SAN\n    certificateFileName\n    certificateFile {\n      id\n      name\n    }\n    createdAt\n    updatedAt\n    certificates {\n      region\n      status\n      expirationDate\n    }\n  }\n}\n"
_Q_LIST_ALL = "query listSaasCertificates($filters: CertificateFilter, $paging: Paging) {\n  listSaasCertificates(filters: $filters, paging: $paging) {\n    certificateId\n    certificateType\n    certificateFileName\n    domains\n    SAN\n    certificates {\n      region\n      status\n      expirationDate\n    }\n  }\n}\n"
_Q_FILE = "query file($getFileId: ID!) {\n  getFile(id: $getFileId) {\n    name\n    data\n    createDate\n  }\n}\n"


def get_encryption_public_key(client: WafClient, profile_id: str, region: str) -> str:
    """RSA public key used to encrypt the local AES key. sensitiveFieldName
    "nexusCertificate" identifies the kind of secret being uploaded."""
    data = client.gql("PublicKey", _Q_PUBLIC_KEY, {"sensitiveFieldName": "nexusCertificate", "profileId": profile_id, "region": region})
    key = (data or {}).get("getPublicKey")
    if not key:
        raise WafApiError("getPublicKey returned no key")
    return key


def encrypt_private_key(private_key_pem: str, public_key_pem: str) -> tuple[str, str]:
    """Hybrid AES-CBC + RSA-OAEP encryption, byte-compatible with the portal
    (WebCrypto):
      1. Random AES-256 key + 16-byte IV.
      2. AES-CBC with PKCS#7 padding over the private key PEM.
      3. RSA-OAEP (SHA-256, MGF1-SHA-256) over the AES key.
      4. encryptedData = base64(IV) + base64(ciphertext); encryptedKey = base64(RSA blob).
    """
    aes_key = os.urandom(32)
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(private_key_pem.encode()) + padder.finalize()
    enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    ciphertext = enc.update(padded) + enc.finalize()
    # The backend's key may come with or without PEM armour: decode the base64
    # body either way (as the Deno version does).
    der = base64.b64decode(re.sub(r"-----(BEGIN|END) PUBLIC KEY-----|\s+", "", public_key_pem))
    pub = serialization.load_der_public_key(der)
    wrapped = pub.encrypt(  # type: ignore[union-attr]
        aes_key,
        asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    b64 = lambda b: base64.b64encode(b).decode()
    return b64(iv) + b64(ciphertext), b64(wrapped)


def explain_create_error(name: str, message: str) -> str:
    """Turns the backend messages seen in tests into actionable ones."""
    if re.search(r"already exist", message, re.I):
        return (
            f'the name "{name}" is already used by another certificate on the platform. '
            f'Certificate names must be unique: when renewing, give the new certificate a new name '
            f'(e.g. "{name}-2027") and point apply.yaml to it. ({message})'
        )
    if re.search(r"already assigned", message, re.I):
        return f"this exact certificate is already on the platform ({message})"
    return message


def create_saas_certificate(client: WafClient, profile_id: str, region: str, domain: str, encrypted_data: str, encrypted_key: str, cert: LoadedCert) -> str:
    """Creates a BYOC certificate object and returns its id. ``domain`` is
    mandatory in the input but does NOT link the certificate. Raises
    WafApiError with the backend message on failure."""
    data = client.gql("createSaasCertificate", _M_CREATE, {
        "certificateInput": {
            "certificateType": "BYOC",
            "encryptedFieldValue": encrypted_data,
            "encryptedKey": encrypted_key,
            "certificate": cert.fullchain,
            "certificateFile": "data:application/octet-stream;base64," + base64.b64encode(cert.fullchain.encode()).decode(),
            "certFileName": cert.cert_file_name,
            "keyFileName": cert.key_file_name,
            "sensitiveFieldName": "nexusCertificate",
            "profileId": profile_id,
            "regions": [region],
            "domain": domain,
        }
    })
    cert_id = ((data or {}).get("createSaasCertificate") or {}).get("certificateId")
    if not cert_id:
        raise WafApiError("createSaasCertificate returned no certificateId")
    return cert_id


def link_saas_certificate(client: WafClient, domain: str, certificate_id: str) -> bool:
    """Links an existing certificate to a domain. Raises WafApiError on failure."""
    data = client.gql("linkSaasCertificate", _M_LINK, {"domain": domain, "certificateId": certificate_id})
    return (data or {}).get("linkSaasCertificate") is True


def list_certificates_for_domain(client: WafClient, domain: str, region: str) -> list[PlatformCert]:
    """BYOC certificates usable for ``domain`` (the backend matches it against
    each cert's SAN, wildcards included). Always pass the region: the domain
    filter alone returns nothing for wildcard certificates."""
    data = client.gql("listSaasCertificates", _Q_LIST_BY_DOMAIN, {
        "filters": {"certificateType": "BYOC", "domain": domain, "region": region},
        "paging": {"offset": 0, "limit": 50},
    })
    return [PlatformCert.from_api(c) for c in (data or {}).get("listSaasCertificates") or []]


def list_all_certificates(client: WafClient, region: str) -> list[PlatformCert]:
    """Every certificate (BYOC and CPManaged) of the region, paginated."""
    page_size = 100
    out: list[PlatformCert] = []
    offset = 0
    while True:
        data = client.gql("listSaasCertificates", _Q_LIST_ALL, {"filters": {"region": region}, "paging": {"offset": offset, "limit": page_size}})
        page = (data or {}).get("listSaasCertificates") or []
        out.extend(PlatformCert.from_api(c) for c in page)
        if len(page) < page_size:
            return out
        offset += page_size


def _get_file_pem(client: WafClient, file_id: str) -> str | None:
    data = client.try_gql("file", _Q_FILE, {"getFileId": file_id})
    url = ((data or {}).get("getFile") or {}).get("data")
    if not url:
        return None
    b64 = url.split(",", 1)[1] if "," in url else url
    try:
        return base64.b64decode(b64).decode()
    except (ValueError, UnicodeDecodeError):
        return None


def find_uploaded_certificate(client: WafClient, region: str, domain: str, leaf: str) -> str | None:
    """Id of a certificate already on the platform whose leaf is identical to
    ``leaf`` (among those usable for ``domain``), or None."""
    for c in list_certificates_for_domain(client, domain, region):
        if not c.file_id:
            continue
        pem = _get_file_pem(client, c.file_id)
        first = pem_certs(pem)[0] if pem and pem_certs(pem) else None
        if first and pem_body(first) == leaf:
            return c.certificate_id
    return None


# ---------------------------------------------------------------------------
# apply.yaml
# ---------------------------------------------------------------------------


@dataclass
class ApplyAction:
    kind: str                   # "link" | "skip" | "error"
    domain: str
    label: str
    cert: PlatformCert | None = None
    replaces: list[PlatformCert] = field(default_factory=list)
    reason: str = ""


HOSTNAME_RE = re.compile(r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _cert_label(c: PlatformCert) -> str:
    return f'"{c.name}" ({c.certificate_id})' if c.name else f"(no name) {c.certificate_id}"


_ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$")


def _parse_expiry(s: str) -> datetime | None:
    """ISO-8601 date as the API returns it (with or without fraction / zone;
    no zone = UTC). Normalised by hand: Python 3.10's fromisoformat only takes
    3- or 6-digit fractions."""
    m = _ISO_RE.match(s.strip())
    if not m:
        return None
    date, time_, frac, tz = m.groups()
    if len(time_) == 5:
        time_ += ":00"
    frac = (frac or "0")[:6].ljust(6, "0")
    tz = "+00:00" if tz in (None, "Z") else (tz if ":" in tz else f"{tz[:3]}:{tz[3:]}")
    try:
        return datetime.fromisoformat(f"{date}T{time_}.{frac}{tz}")
    except ValueError:
        return None


def _present(v: Any) -> bool:
    return v is not None and str(v).strip() != ""


def plan_apply(raw: Any, platform: list[PlatformCert], asset_domains: set[str] | None, now: datetime | None = None) -> list[ApplyAction]:
    """Pure: decides what to do with each apply.yaml entry, given the
    certificates on the platform and (optionally) the domains of the tenant's
    assets.
      link  -> linkSaasCertificate(domain, cert)
      skip  -> already linked to that certificate
      error -> reported, nothing sent (an unknown certificateId in a link would
               unlink the domain in the draft: never sent blind)"""
    now = now or datetime.now(timezone.utc)
    if not isinstance(raw, list):
        return [ApplyAction("error", "-", "-", reason="apply: must be a list")]
    seen: set[str] = set()
    out: list[ApplyAction] = []
    for i, e in enumerate(raw):
        e = e if isinstance(e, dict) else {}
        domain = str(e.get("domain") or "").strip().lower().rstrip(".")
        label = str(e.get("certificate") if _present(e.get("certificate")) else e.get("certificate_id") or "?")

        def err(reason: str) -> ApplyAction:
            return ApplyAction("error", domain or f"apply[{i}]", label, reason=reason)

        if not domain:
            out.append(err("domain is required"))
            continue
        if "/" in domain or ":" in domain:
            out.append(err(f'domain must be a hostname, not a URL ("{e.get("domain")}")'))
            continue
        if not HOSTNAME_RE.match(domain):
            out.append(err(f'"{e.get("domain")}" is not a valid hostname'))
            continue
        if domain in seen:
            out.append(err("domain listed more than once in apply:"))
            continue
        seen.add(domain)
        has_name, has_id = _present(e.get("certificate")), _present(e.get("certificate_id"))
        if has_name == has_id:
            out.append(err("set exactly one of certificate (portal name) or certificate_id"))
            continue
        if asset_domains is not None and domain not in asset_domains:
            out.append(err(f"{domain} is not a domain of any asset in the tenant"))
            continue

        if has_name:
            name = str(e["certificate"]).strip()
            matches = [c for c in platform if c.name == name]
            if not matches:
                ci = next((c for c in platform if (c.name or "").lower() == name.lower()), None)
                hint = f' (did you mean "{ci.name}"? names are case-sensitive)' if ci else ""
                out.append(err(f'no certificate named "{name}" on the platform{hint}'))
                continue
            if len(matches) > 1:
                ids = ", ".join(c.certificate_id for c in matches)
                out.append(err(f'{len(matches)} certificates are named "{name}" — use certificate_id ({ids})'))
                continue
            cert = matches[0]
        else:
            cid = str(e["certificate_id"]).strip()
            cert = next((c for c in platform if c.certificate_id == cid), None)
            if cert is None:
                out.append(err(f"no certificate with id {cid} on the platform"))
                continue

        if cert.certificate_type != "BYOC":
            out.append(err(f"{_cert_label(cert)} is a {cert.certificate_type} certificate — only uploaded (BYOC) certificates can be applied"))
            continue
        if not cert_covers(cert.san, domain):
            out.append(err(f"{_cert_label(cert)} does not cover {domain} (SAN: {', '.join(cert.san) or 'none'})"))
            continue
        # The status stays ISSUED after expiry: check the date.
        raw_dates = [r["expirationDate"] for r in cert.regions if r.get("expirationDate")]
        expiries = [_parse_expiry(d) for d in raw_dates]
        if None in expiries:
            out.append(err(f"{_cert_label(cert)}: cannot read its expiry date ({', '.join(raw_dates)})"))
            continue
        if expiries and min(expiries) <= now:
            out.append(err(f"{_cert_label(cert)} expired on {min(expiries).date().isoformat()}"))
            continue
        not_issued = [r for r in cert.regions if r.get("status") != "ISSUED"]
        if not_issued:
            states = ", ".join(f"{r.get('region')}: {r.get('status')}" for r in not_issued)
            out.append(err(f"{_cert_label(cert)} is not ISSUED ({states})"))
            continue

        if domain in cert.domains:
            out.append(ApplyAction("skip", domain, label, cert=cert))
            continue
        replaces = [c for c in platform if c is not cert and domain in c.domains]
        out.append(ApplyAction("link", domain, label, cert=cert, replaces=replaces))
    return out
