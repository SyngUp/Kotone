#!/usr/bin/env python3
"""End-to-end kotone example: build an SPC message and read it back.

Run from the repository root:

    PYTHONPATH=. python examples/generate_demo.py

The script generates a throwaway self-signed certificate (so it needs no input
files), builds an SPC v2 message, writes it to demo.spc next to this script and
parses it again, printing the semantic TLLV blocks.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from kotone import SpcRequest, generate, inspect_spc


def make_self_signed():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kotone demo")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.DER)


def main() -> int:
    key, cert_der = make_self_signed()

    request = SpcRequest(
        cert_der=cert_der,
        key_uri="skd://example.invalid/p1479599888/c6",
        adam_id=1479599888,
        now=1_700_000_000,
        seed=7,
    )
    result = generate(request)
    out = Path(__file__).with_name("demo.spc")
    out.write_bytes(result.data)

    s = result.summary
    print(f"wrote {out} - {s['total_len']} bytes "
          f"({s['header_len']} header + {s['payload_len']} payload)")
    print(f"semantic blocks: {s['tllv_semantic_blocks']}, "
          f"padding blocks: {s['tllv_padding_blocks']}")

    parsed = inspect_spc(result.data, expected_cert_der=cert_der, private_key=key)
    print(f"checks: {parsed['checks']}")
    print("TLLV blocks:")
    for block in parsed["blocks"]:
        kind = "sem" if block["is_semantic"] else "pad"
        print(f"  [{kind}] {block['tag']} {block['name']:<26} "
              f"total={block['total']:<4} vlen={block['vlen']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
