"""Golden vector and round-trip tests for ExtDeviceAuthBlock (88 B) and macOS DeviceIdentity (36 B)."""

import hashlib
import unittest

import kotone
from kotone import device_auth, options
from helpers import make_cert


class DeviceAuthTests(unittest.TestCase):
    def test_ext_device_auth_block_golden_vectors(self) -> None:
        g0_expected = (
            bytes.fromhex("0000000200000050")
            + bytes.fromhex(
                "1324c4b50303385691aea05f252e8267"
                "010d6d3bb1ea8ab4e55ce566cd0c743e"
                "481bb505a60780a7a30f7c1e4b622062"
                "33738fe21710bcbdde50d7b50d6c0dca"
                "4b005bab277a16c037d333bd7e7a9f42"
            )
        )
        g1_expected = (
            bytes.fromhex("0000000200000050")
            + bytes.fromhex(
                "e92c2ed8770c3303ccd8a474b1bf1d54"
                "3f5e496ece14006f6f70ee309e227166"
                "8baf0498615a6ba3d9d8b76abdd7640f"
                "ed5a122007bb2efa2d068ce27436b5c2"
                "c3a3ec4739599e7f8c4c71cf8a672dbf"
            )
        )
        b0 = device_auth.encode_ext_device_auth_block(plaintext_body=bytes(80))
        b1 = device_auth.encode_ext_device_auth_block(plaintext_body=bytes(range(80)))
        self.assertEqual(b0, g0_expected)
        self.assertEqual(b1, g1_expected)
        self.assertEqual(device_auth.decode_ext_device_auth_block(b0)["plaintext_body"], bytes(80))
        self.assertEqual(device_auth.decode_ext_device_auth_block(b1)["plaintext_body"], bytes(range(80)))

        with self.assertRaises(ValueError):
            device_auth.encode_ext_device_auth_block(plaintext_body=b"short")
        with self.assertRaises(ValueError):
            device_auth.encode_ext_device_auth_block()
        with self.assertRaises(ValueError):
            device_auth.decode_ext_device_auth_block(b"short")

    def test_ext_device_auth_block_structured_windows_and_macos(self) -> None:
        _, cert_der = make_cert(2048, "device auth test")
        nonce = bytes.fromhex("00112233445566778899aabbccddeeff")
        material = bytes(range(0x20, 0x40))
        win_block = kotone.encode_ext_device_auth_block(
            cert_der=cert_der,
            nonce=nonce,
            session_material=material,
        )
        self.assertEqual(len(win_block), 88)
        decoded = kotone.decode_ext_device_auth_block(win_block)
        self.assertEqual(decoded["version"], 2)
        self.assertEqual(decoded["body_len"], 80)
        self.assertEqual(decoded["nonce"], nonce)
        self.assertEqual(decoded["flags"], 0x14080100)
        self.assertEqual(decoded["auth_type"], 4)
        self.assertEqual(decoded["cert_sha1"], hashlib.sha1(cert_der).digest())
        self.assertEqual(decoded["session_material_len"], 32)
        self.assertEqual(decoded["session_material"], material)

        mac_block = device_auth.encode_ext_device_auth_block(
            cert_der=cert_der,
            nonce=b"\xaa" * 16,
            session_material=b"\xbb" * 32,
            auth_type=device_auth.EXT_DEVICE_AUTH_TYPE_MACOS,
        )
        self.assertEqual(device_auth.decode_ext_device_auth_block(mac_block)["auth_type"], 2)

    def test_macos_device_identity_and_io_platform_uuid_roundtrip(self) -> None:
        uuid_bytes = bytes.fromhex("0123456789abcdef0123456789abcdef")
        dev_id = device_auth.encode_macos_device_identity_value(
            uuid_bytes,
            version=1,
            flags=2,
            os_version=0x001A0703,
        )
        self.assertEqual(len(dev_id), device_auth.MACOS_DEVICE_IDENTITY_LEN)
        self.assertEqual(
            dev_id,
            bytes.fromhex(
                "0000000100000002"
                "0123456789abcdef0123456789abcdef"
                "0000000000000000001a0703"
            ),
        )
        with self.assertRaises(ValueError):
            device_auth.encode_macos_device_identity_value(b"short")

        uuid_str = "12345678-9ABC-DEF0-1234-56789ABCDEF0"
        encoded = options.SpcTllvOptions.encode_macos_device_identity_from_uuid(
            uuid_str.lower(),
            version=1,
            flags=0,
            os_version=0x001A0703,
        )
        decoded = options.SpcTllvOptions.decode_macos_device_identity_value(encoded)
        self.assertEqual(decoded["version"], 1)
        self.assertEqual(decoded["flags"], 0)
        self.assertEqual(decoded["platform_uuid"], bytes.fromhex("123456789abcdef0123456789abcdef0"))
        self.assertEqual(decoded["platform_uuid_str"], uuid_str)
        self.assertEqual(decoded["reserved"], (0, 0))
        self.assertEqual(decoded["os_version"], 0x001A0703)

        with self.assertRaises(ValueError):
            device_auth.encode_macos_device_identity_from_uuid("not-a-uuid")
        with self.assertRaises(ValueError):
            device_auth.decode_macos_device_identity_value(b"\x00" * 16)


if __name__ == "__main__":
    unittest.main()
