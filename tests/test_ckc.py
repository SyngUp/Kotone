"""Tests for offline CKC container parsing, v1 unwrap, and extended video-key TLV inspection."""

import struct
import unittest

from kotone import ckc, container


def _pack_slab(tag: int, value: bytes) -> bytes:
    total = ((len(value) + 15) // 16) * 16 if value else 16
    pad = bytes(total - len(value))
    return struct.pack(">QII", tag, total, len(value)) + value + pad


def _build_v1_ckc(
    *,
    r1: bytes,
    anti_replay_seed: bytes,
    sk: bytes,
    content_key: bytes,
    content_iv: bytes,
) -> bytes:
    enc_key = container.aes128_ecb_encrypt(sk, content_key)
    plain = _pack_slab(ckc.TAG_R1, r1) + _pack_slab(ckc.TAG_ENCRYPTED_CK, content_iv + enc_key)
    iv = bytes(range(16, 32))
    wrap_key = ckc.ckc_wrap_key(r1, anti_replay_seed)
    ct = container.aes128_cbc_encrypt_nopad(wrap_key, iv, plain)
    return struct.pack(">II", 1, 0) + iv + struct.pack(">I", len(ct)) + ct


def _build_extended_ckc(
    *,
    r1: bytes,
    anti_replay_seed: bytes,
    content_iv: bytes,
    wrapped_key: bytes,
    hdcp_val: int,
    sec_level: int = ckc.SECURITY_LEVEL_BASELINE,
    session_key_ver: int = ckc.SESSION_KEY_GENERIC,
    extended_blob: bytes | None = None,
) -> bytes:
    ext_blob = extended_blob if extended_blob is not None else bytes(range(256)) + bytes(range(192))
    ext_header = struct.pack(">II", 1, 0xEEAF6EA4) + b"\x00" * 4 + bytes(range(20))
    ext_ck_val = struct.pack(">II", 0x20, len(ext_blob)) + content_iv + wrapped_key + ext_header + ext_blob
    sk_ver_val = struct.pack(">IIQ", 1, 0, session_key_ver)
    hdcp_bytes = struct.pack(">QQ", hdcp_val, 0)
    sec_bytes = struct.pack(">IIQ", 1, 0, sec_level)
    plain = (
        _pack_slab(ckc.TAG_R1, r1)
        + _pack_slab(ckc.TAG_EXTENDED_CK, ext_ck_val)
        + _pack_slab(ckc.TAG_SESSION_KEY_VERSION_USED, sk_ver_val)
        + _pack_slab(ckc.TAG_HDCP, hdcp_bytes)
        + _pack_slab(ckc.TAG_SECURITY_LEVEL_REQUIRED, sec_bytes)
    )
    iv = bytes(range(16, 32))
    wrap_key = ckc.ckc_wrap_key(r1, anti_replay_seed)
    ct = container.aes128_cbc_encrypt_nopad(wrap_key, iv, plain)
    return struct.pack(">II", 1, 0x00003611) + iv + struct.pack(">I", len(ct)) + ct


class CkcTests(unittest.TestCase):
    def setUp(self) -> None:
        self.r1 = bytes(range(44))
        self.seed = bytes(range(16))
        self.sk = bytes(range(16, 32))
        self.content_key = bytes(range(32, 48))
        self.content_iv = bytes(range(48, 64))

    def test_v1_roundtrip_and_r1_mismatch(self) -> None:
        blob = _build_v1_ckc(
            r1=self.r1,
            anti_replay_seed=self.seed,
            sk=self.sk,
            content_key=self.content_key,
            content_iv=self.content_iv,
        )
        msg = ckc.parse_ckc(blob)
        self.assertEqual(msg.version, 1)
        res = ckc.unwrap_ckc(msg, r1=self.r1, anti_replay_seed=self.seed, sk=self.sk)
        self.assertEqual(res.key, self.content_key)
        self.assertEqual(res.iv, self.content_iv)

        with self.assertRaises(ckc.CkcError):
            ckc.unwrap_ckc(msg, r1=bytes(44), anti_replay_seed=self.seed, sk=self.sk)
        with self.assertRaises(ckc.CkcError):
            ckc.parse_ckc(blob[:-1])

    def test_parse_session_key_version(self) -> None:
        gen = ckc.parse_session_key_version(struct.pack(">IIQ", 1, 0, ckc.SESSION_KEY_GENERIC))
        self.assertEqual(gen.version, 1)
        self.assertEqual(gen.kind, "generic")
        vid = ckc.parse_session_key_version(struct.pack(">IIQ", 1, 0, ckc.SESSION_KEY_VIDEO))
        self.assertEqual(vid.kind, "video")
        with self.assertRaises(ckc.CkcError):
            ckc.parse_session_key_version(b"short")

    def test_unwrap_extended_ckc_samples(self) -> None:
        c0_iv = bytes.fromhex("3ae4f55995491e7afed41100600534a6")
        c1_iv = bytes.fromhex("2cbb75542c8edb8dd4fb64a198394825")
        for label, iv, hdcp_val, hdcp_name in (
            ("c0", c0_iv, ckc.HDCP_NOT_REQUIRED, "none"),
            ("c1", c1_iv, ckc.HDCP_TYPE_0, "type-0"),
        ):
            with self.subTest(variant=label):
                blob = _build_extended_ckc(
                    r1=self.r1,
                    anti_replay_seed=self.seed,
                    content_iv=iv,
                    wrapped_key=bytes(range(16)),
                    hdcp_val=hdcp_val,
                )
                msg = ckc.parse_ckc(blob)
                ext, meta, slabs = ckc.unwrap_ckc_extended(
                    msg, r1=self.r1, anti_replay_seed=self.seed
                )
                self.assertEqual(ext.primary_len, 0x20)
                self.assertEqual(ext.extended_len, 0x1C0)
                self.assertEqual(ext.content_iv, iv)
                self.assertEqual(ext.header_version, 1)
                self.assertEqual(ext.header_magic, 0xEEAF6EA4)
                self.assertEqual(len(ext.extended_blob), 448)
                self.assertEqual(meta.key_format_tag, ckc.TAG_EXTENDED_CK)
                assert meta.session_key_version is not None
                self.assertEqual(meta.session_key_version.kind, "generic")
                self.assertEqual(meta.hdcp_level, hdcp_name)
                self.assertEqual(meta.security_level_required, "baseline")
                self.assertEqual(len(slabs), 5)

                with self.assertRaises(ckc.CkcError) as ctx:
                    ckc.unwrap_ckc(msg, r1=self.r1, anti_replay_seed=self.seed, sk=self.sk)
                self.assertIn("0x657f8b8da628ef83", str(ctx.exception))
                self.assertEqual(ctx.exception.detail.get("hdcp_level"), hdcp_name)
                self.assertEqual(ctx.exception.detail.get("content_iv_hex"), iv.hex())

    def test_parse_extended_ck_rejects_malformed(self) -> None:
        with self.assertRaises(ckc.CkcError):
            ckc.parse_extended_ck(b"\x00" * 16)
        with self.assertRaises(ckc.CkcError):
            ckc.parse_extended_ck(struct.pack(">II", 0x10, 0x1C0) + b"\x00" * 512)
        with self.assertRaises(ckc.CkcError):
            ckc.parse_extended_ck(struct.pack(">II", 0x20, 0x1C0) + b"\x00" * 100)


if __name__ == "__main__":
    unittest.main()
