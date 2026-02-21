import hashlib
import json
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Dict, List, Optional

from .crypto_primitives import (
    canonical_json_bytes,
    isoformat_z,
    parse_iso_z,
    rsa_sign,
    rsa_verify,
    utc_now,
)


@dataclass
class CertValidationResult:
    leaf_cert: Dict
    leaf_public_key: Dict[str, str]
    leaf_subject: str


def cert_tbs(cert: Dict) -> bytes:
    obj = dict(cert)
    obj.pop("signature", None)
    return canonical_json_bytes(obj)


def cert_fingerprint(cert: Dict) -> str:
    return hashlib.sha256(canonical_json_bytes(cert)).hexdigest()


def make_certificate(
    issuer: str,
    subject: str,
    subject_public_key: Dict[str, str],
    issuer_private_key: Dict[str, str],
    serial: int,
    is_ca: bool,
    valid_days: int,
) -> Dict:
    now = utc_now()
    cert = {
        "version": 1,
        "serial": serial,
        "issuer": issuer,
        "subject": subject,
        "not_before": isoformat_z(now),
        "not_after": isoformat_z(now + timedelta(days=valid_days)),
        "is_ca": is_ca,
        "public_key": subject_public_key,
    }
    signature = rsa_sign(issuer_private_key, cert_tbs(cert))
    cert["signature"] = signature.hex()
    return cert


def verify_cert_signature(cert: Dict, issuer_public_key: Dict[str, str]) -> bool:
    sig = bytes.fromhex(cert["signature"])
    return rsa_verify(issuer_public_key, cert_tbs(cert), sig)


def verify_validity_window(cert: Dict, now=None) -> bool:
    now = now or utc_now()
    return parse_iso_z(cert["not_before"]) <= now <= parse_iso_z(cert["not_after"])


def write_json(path: Path, obj: Dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def load_json(path: str) -> Dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_chain(path: str) -> List[Dict]:
    content = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(content, list):
        raise ValueError("certificate chain file must contain a JSON list")
    return content


def validate_chain(
    peer_chain: List[Dict],
    trusted_root_cert: Dict,
    expected_leaf_subject: Optional[str] = None,
) -> CertValidationResult:
    if len(peer_chain) < 2:
        raise ValueError("peer chain must contain at least leaf and intermediate certs")

    leaf = peer_chain[0]
    intermediate = peer_chain[1]
    root = trusted_root_cert

    if leaf["issuer"] != intermediate["subject"]:
        raise ValueError("leaf issuer does not match intermediate subject")
    if intermediate["issuer"] != root["subject"]:
        raise ValueError("intermediate issuer does not match trusted root subject")

    if not intermediate.get("is_ca", False):
        raise ValueError("intermediate certificate is not marked as CA")
    if leaf.get("is_ca", False):
        raise ValueError("leaf certificate must not be a CA cert")

    if not verify_cert_signature(intermediate, root["public_key"]):
        raise ValueError("invalid intermediate certificate signature")
    if not verify_cert_signature(leaf, intermediate["public_key"]):
        raise ValueError("invalid leaf certificate signature")

    if not verify_validity_window(root):
        raise ValueError("trusted root certificate is outside validity period")
    if not verify_validity_window(intermediate):
        raise ValueError("intermediate certificate is outside validity period")
    if not verify_validity_window(leaf):
        raise ValueError("leaf certificate is outside validity period")

    if expected_leaf_subject and leaf["subject"] != expected_leaf_subject:
        raise ValueError(
            f"peer identity mismatch: expected {expected_leaf_subject}, got {leaf['subject']}"
        )

    return CertValidationResult(
        leaf_cert=leaf, leaf_public_key=leaf["public_key"], leaf_subject=leaf["subject"]
    )

