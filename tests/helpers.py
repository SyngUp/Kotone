"""Shared helpers for the kotone test-suite (throwaway certificates)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parents[2]
PROJECT_DIR = REPO_ROOT / "kotone"


def make_cert(key_size: int = 2048, common_name: str = "kotone test"):
    """Return (private_key, der_bytes) for a freshly generated self-signed cert."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=7))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


def make_bundle():
    """Return (leaf_key, bundle_der) mirroring a 1024-bit FPS cert followed by a 2048-bit leaf."""
    _, first_der = make_cert(1024, "fps intermediate")
    leaf_key, leaf_der = make_cert(2048, "fps leaf")
    return leaf_key, first_der + leaf_der
