"""Golden encoding tests for SpcTllvOptions presets, TLLV alignment, and SPC v3 containers."""

from dataclasses import replace
import struct
import unittest

import kotone
from kotone import container, device_auth, generator, options, tllv
from helpers import make_cert


class SpcOptionsAndV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.priv_key, self.cert_der = make_cert(2048, "kotone v3 test")

    def test_baseline_reference_and_windows_preset_golden_encodings(self) -> None:
        base = options.SpcTllvOptions.baseline()
        self.assertEqual(base.security_level, options.SECURITY_LEVEL_BASELINE)
        self.assertEqual(base.capabilities_low, options.CAPABILITIES_BASELINE)
        self.assertEqual(base.protocol_versions_supported, (1,))
        self.assertIsNone(base.encode_supported_key_formats())

        ref = options.SpcTllvOptions.reference_client()
        self.assertEqual(ref.security_level, options.SECURITY_LEVEL_MAIN)
        self.assertEqual(ref.device_type, options.DEVICE_TYPE_MAC)
        self.assertEqual(
            ref.encode_supported_key_formats(),
            struct.pack(
                ">IIIQQQ",
                1,
                0,
                3,
                options.KEY_FORMAT_V1_ENCRYPTED_CK,
                options.KEY_FORMAT_EXTENDED_ALT,
                options.KEY_FORMAT_VIDEO_EXTENDED,
            ),
        )

        win = options.SpcTllvOptions.windows_client()
        self.assertEqual(
            win.encode_security_level_report().hex(),
            "00000001000000004e7fd92421d588b400000000",
        )
        self.assertEqual(
            win.encode_capabilities().hex(),
            "0000000000000000000000000000007f",
        )
        self.assertEqual(win.encode_protocol_version_used().hex(), "00000001")
        self.assertEqual(win.encode_protocol_versions_supported().hex(), "000000010000000200000004")
        skf = win.encode_supported_key_formats()
        assert skf is not None
        self.assertEqual(
            skf.hex(),
            "000000010000000000000003ffffffffaf0e3d5a00000000476b5220ffffffffa628ef83",
        )
        dev = win.encode_device_info()
        assert dev is not None
        self.assertEqual(dev.hex(), "fffffffff1832ac90000000000000001")
        self.assertIsNone(win.encode_streaming_indicator())
        airplay = options.SpcTllvOptions(
            streaming_indicator=options.STREAMING_INDICATOR_AIRPLAY
        ).encode_streaming_indicator()
        assert airplay is not None
        self.assertEqual(airplay.hex(), "abb0256a31843974")
        av_adapter = options.SpcTllvOptions(
            streaming_indicator=options.STREAMING_INDICATOR_AV_ADAPTER
        ).encode_streaming_indicator()
        assert av_adapter is not None
        self.assertEqual(av_adapter.hex(), "b25e8adbee01f4d5")
        ext_flags = win.encode_windows_ext_flags()
        assert ext_flags is not None
        self.assertEqual(ext_flags.hex(), "00000000")
        self.assertEqual(
            options.SpcTllvOptions.encode_windows_ext_context_value(0x0102030405060708).hex(),
            "87e5ac0800000000010203040506070800000000",
        )

    def test_macos_presets_and_supported_key_formats_full_64bit(self) -> None:
        mac_main = options.SpcTllvOptions.macos_client()
        self.assertEqual(mac_main.security_level, options.SECURITY_LEVEL_MAIN)
        self.assertEqual(mac_main.capabilities_low, options.CAPABILITIES_MAIN)
        self.assertEqual(mac_main.device_type, options.DEVICE_TYPE_MAC)
        self.assertEqual(mac_main.protocol_versions_supported, (1, 2, 4))
        self.assertEqual(mac_main.kext_deny_list_version, 0)
        self.assertIsNone(mac_main.windows_ext_flags)

        mac_kf = mac_main.encode_supported_key_formats()
        win_kf = options.SpcTllvOptions.windows_client().encode_supported_key_formats()
        assert mac_kf is not None and win_kf is not None
        self.assertEqual(
            mac_kf.hex(),
            "00000001000000000000000358b38165af0e3d5ac548fe97476b5220657f8b8da628ef83",
        )
        self.assertNotEqual(mac_kf, win_kf)

        mac_sw = options.SpcTllvOptions.macos_client(main=False)
        self.assertEqual(mac_sw.security_level, options.SECURITY_LEVEL_BASELINE)
        self.assertEqual(mac_sw.capabilities_low, options.CAPABILITIES_BASELINE)

    def test_spc_v3_container_roundtrip_cmac_and_tamper(self) -> None:
        plain = bytes(range(16)) * 4
        mk = bytes.fromhex("00112233445566778899aabbccddeeff")
        raw, returned_mk, enc_iv = container.build_spc_v3_container(plain, self.cert_der, master_key=mk)
        self.assertEqual(returned_mk, mk)
        self.assertEqual(len(raw), container.SPC_V3_HEADER_LEN + len(plain) + container.SPC_V3_INTEGRITY_TAG_LEN)

        parsed_priv = container.parse_spc_v3_container(
            raw, expected_cert_der=self.cert_der, private_key=self.priv_key
        )
        self.assertTrue(parsed_priv["valid"], parsed_priv["checks"])
        self.assertEqual(parsed_priv["master_key"], mk)
        self.assertEqual(parsed_priv["data_iv"], enc_iv)
        self.assertEqual(parsed_priv["plaintext_tllv"], plain)

        tampered = bytearray(raw)
        tampered[container.SPC_V3_HEADER_LEN + 2] ^= 0x01
        bad = container.parse_spc_v3_container(
            bytes(tampered), expected_cert_der=self.cert_der, private_key=self.priv_key
        )
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["checks"]["cmac_valid"])

    def test_build_spc_v3_video_with_macos_tags_and_inspect_v3(self) -> None:
        dev_id = device_auth.encode_macos_device_identity_from_uuid(
            "A1B2C3D4-E5F6-4789-ABCD-0123456789AB",
            os_version=0x001A0703,
        )
        ext_auth = device_auth.encode_ext_device_auth_block(
            cert_der=self.cert_der,
            nonce=b"\x11" * 16,
            session_material=b"\x22" * 32,
            auth_type=device_auth.EXT_DEVICE_AUTH_TYPE_MACOS,
        )
        mac_ext = bytes.fromhex("0102030405060708")
        as_attest = b"\x30\x82\x00\x20" + b"\x55" * 32
        as_chip = bytes(range(28))
        r2_v3 = b"\x01" + b"\x33" * 20
        sk_r1_v3 = options.SKR1_V3_VERSION_UUID + b"\x44" * 80

        opts = options.SpcTllvOptions.macos_v3_video(
            main=True,
            ext_device_auth=ext_auth,
            device_identity=dev_id,
            macos_platform_ext=mac_ext,
            apple_silicon_attestation=as_attest,
            apple_silicon_chip_id=as_chip,
            r2_v3=r2_v3,
            sk_r1_v3=sk_r1_v3,
        )
        res = kotone.build_spc_v3_video(
            self.cert_der,
            "skd://example.invalid/p1503996182/c2",
            6798854408,
            seed=19,
            now=1700000000,
            tllv_options=opts,
        )
        self.assertEqual(res.summary["spc_version"], 3)
        self.assertTrue(res.summary["has_video_session_key"])

        insp = generator.inspect_spc(
            res.data, expected_cert_der=self.cert_der, private_key=self.priv_key
        )
        self.assertTrue(insp["valid"], insp["checks"])
        self.assertTrue(insp["decrypted"])
        blocks = {b["tag"]: b["value"] for b in insp["tllvs"]}
        tags = [b["tag"] for b in insp["tllvs"]]
        self.assertEqual(blocks[tllv.TAG_PROTOCOL_VERSION_USED], struct.pack(">I", 2))
        self.assertEqual(blocks[tllv.TAG_DEVICE_IDENTITY], dev_id)
        self.assertEqual(blocks[tllv.TAG_EXT_DEVICE_AUTH_BLOCK], ext_auth)
        self.assertEqual(blocks[tllv.TAG_MACOS_PLATFORM_EXT], mac_ext)
        self.assertEqual(blocks[tllv.TAG_APPLE_SILICON_ATTESTATION], as_attest)
        self.assertEqual(blocks[tllv.TAG_APPLE_SILICON_CHIP_ID], as_chip)
        self.assertEqual(blocks[tllv.TAG_R2_V3], r2_v3)
        self.assertEqual(blocks[tllv.TAG_SKR1_V3], sk_r1_v3)
        self.assertLess(tags.index(tllv.TAG_R2), tags.index(tllv.TAG_R2_V3))
        self.assertLess(tags.index(tllv.TAG_R2_V3), tags.index(tllv.TAG_SKR1_V3))

    def test_apply_tllv_options_v2_roundtrip(self) -> None:
        spck = b"\x55" * 16
        base = generator.generate(
            generator.SpcRequest(
                cert_der=self.cert_der,
                key_uri="skd://example.invalid/p1/c2",
                adam_id=42,
                spck=spck,
                seed=23,
                now=1700000000,
            )
        )
        win_opts = replace(
            options.SpcTllvOptions.windows_client(),
            windows_ext_context=options.SpcTllvOptions.encode_windows_ext_context_value(0x1122334455667788),
        )
        rebuilt, aligned = generator.apply_tllv_options(
            base.data,
            cert_der=self.cert_der,
            spck=spck,
            options=win_opts,
            seed=23,
            container_version=container.SPC_V2_VERSION,
        )
        parsed = container.parse_spc(rebuilt, expected_cert_der=self.cert_der, spck=spck)
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["plaintext_tllv"], aligned)
        blocks = {b["tag"]: b["value"] for b in tllv.parse_tllv_stream(aligned)}
        self.assertIn(tllv.TAG_WINDOWS_EXT_FLAGS, blocks)
        self.assertIn(tllv.TAG_WINDOWS_EXT_CONTEXT, blocks)


if __name__ == "__main__":
    unittest.main()
