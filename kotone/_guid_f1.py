"""Pure-Python implementation of GUID segment F1 = G(android_id).

Implements the two-stage byte digest found at RVA 0x2f6380 of the device key
engine's native library. Stage 1 maps the 16-byte ASCII android_id to a
variable-length intermediate buffer
(N = 80 + (5 - sum(aid[i % 16] for i in range(371))) % 121); Stage 2 maps that
buffer to a 20-byte digest whose first 18 bytes are F1.

Each stage's straight-line kernel (_stage1_core / _stage2_core) is the
deobfuscated, bit-exact equivalent of the original MBA-obfuscated disassembly,
preserving all public constants and interfaces.

Validation recorded upstream for this implementation: 7/7 recovered
(android_id, F1) pairs, 100/100 random android_ids against the emulated routine
(full 20 bytes), and 18/18 freshly captured cold-start samples. See
docs/VERIFICATION.md.
"""

from __future__ import annotations

K1_INIT = bytes.fromhex("9efad4bdc50e2bf2730d90997a60aa387db958b480717c5e2da8087d79f03e8fee7bf20956d4bdb84da5584bbf3829aefbb8ccd39b5dfe87f3b650a73c7dd55e")
TBL1    = bytes.fromhex("aa55a033ff98e7f19ae04381623b1c90b2e911a8bc705be1aeaf0425d62a7d3d6742df1cd8f8d11ec9d123c7ed0e1806b61d8b0914a1e328911a9ce890e37146")
K2_INIT = bytes.fromhex("b7692226932fcb35be34d72f2b54270ed1f207e67b4ea13ad10979bcff905825633fc6c121e4d59e81bbe5999653b2f995f89c45ad5d2e99e54475d0ee9ab166")
TBL2    = bytes.fromhex("5ca385c65029e7915d933bce7d2a8590a4b862a73a547d0770e5413fe4df19adc9b7b83974eddbef28cbbb62aae965e78c88b17e8c7bde94fa15567f2830e9f0")

_S1_INIT = bytes.fromhex("2a17800c069b214f78174e119799ab8bd0da7180d2cff761e7ac6c3e6cfc96dd0f9654b67f6d66d267002d1f98dac2fd608e38b69865b9d2d419350856fc8f04")
_S2_INIT = bytes.fromhex("131109fcd6ee6e5ae5f876c7ce37b6031ae5055ddfa31ccca2b40e1aec33d66a405ed53fe9e80dd0cd66408e91c7ba32747a0f44e9afeff9a10b5fe3e4fd0dc1")


def _rol8(x: int, r: int) -> int:
    r &= 7
    return ((x << r) | (x >> ((8 - r) & 7))) & 0xFF


def _ror8(x: int, r: int) -> int:
    r &= 7
    return ((x >> r) | (x << ((8 - r) & 7))) & 0xFF


def _maj(a: int, b: int, c: int) -> int:
    return (a & b) | (c & (a | b))


def _calc_n(aid_bytes: bytes) -> int:
    total = sum(aid_bytes[i % len(aid_bytes)] for i in range(371))
    return 80 + (5 - total) % 121


def _mix_1312(inp: bytes, xor_mask: int) -> bytes:
    n = len(inp)
    b = [inp[i % n] for i in range(328)]
    for i in range(1312):
        idx = i % 328
        a = _rol8(b[(idx + 315) % 328], 3)
        c = _rol8(b[(idx + 271) % 328], 5)
        d = _ror8(b[(idx + 173) % 328], 1)
        b[idx] = ((a ^ b[idx]) + c - d) & 0xFF
    return bytes(x ^ xor_mask for x in b)


def _absorb_xor(
    out: bytearray,
    S: bytes | bytearray,
    K: bytes | bytearray,
    B: bytes | bytearray,
    mask: int,
) -> None:
    n = len(out)
    for arr in (S, K, B):
        for i, v in enumerate(arr):
            out[i % n] ^= v ^ mask


def _diffuse_256_stage1(m_enc: bytearray) -> bytes:
    n = len(m_enc)
    m = bytearray(x ^ 0x47 for x in m_enc)
    for i in range(256):
        j = i % n
        a = _rol8(m[(i + n - (7 % n)) % n], 1)
        b = _rol8(m[(i + n - (37 % n)) % n], 6)
        c = _rol8(m[(i + n - (177 % n)) % n], 5)
        m[j] ^= a ^ b ^ c
    return bytes(m)


def _diffuse_256_stage2(out: bytearray) -> bytes:
    for i in range(256):
        j = i % 20
        c = (20 + i) & 0xFFFFFFFF
        a = _rol8(out[((c - 7) & 0xFFFFFFFF) % 20], 1)
        b = _rol8(out[((c - 37) & 0xFFFFFFFF) % 20], 6)
        d = _rol8(out[((c - 177) & 0xFFFFFFFF) % 20], 5)
        out[j] ^= a ^ b ^ d
    return bytes(out)


def _stage1_core(b328: bytes, n_out: int, k64: bytes = K1_INIT) -> tuple[bytes, bytes, bytes, bytes]:
    if len(b328) != 328 or len(k64) != 64 or not (80 <= n_out <= 200):
        raise ValueError("expected b328(328B), k64(64B), n_out in [80, 200]")
    B = bytearray(b328)
    K = bytearray(k64)
    S = bytearray(_S1_INIT)
    M = bytearray([0x72] * n_out)
    lk_0 = S[((b328[63] & 0x3F) ^ 0x14)]
    B[69] = 0xE0
    lk_1 = K[((b328[114] & 0x3F) ^ 0x14)]
    S[58] = ((b328[92] >> 1) ^ ((((((lk_1 ^ 0x54) + ((lk_1 << 1) ^ 0xA8)) - (((((lk_1 << 1) & 0xFF) ^ 0xA8) + (((lk_1 << 2) & 0xFF) ^ 0x50)) & 8)) + 4) & 0xFF) ^ 0x1B))
    lk_2 = S[((b328[247] & 0x3F) ^ 0x14)]
    K[30] = (k64[30] ^ (((((lk_2 ^ 0x54) * (lk_2 ^ 0x54)) * (lk_2 ^ 0x54)) * (k64[40] ^ 0x54)) & 0xFF))
    lk_3 = TBL1[((b328[17] & 0x3F) ^ 0x14)]
    t_18 = (((k64[34] & 0xCF) ^ 0x44) * ((k64[34] & 0xCF) ^ 0x44))
    sc_0 = ((((t_18 & 0xFF) + 0x49) & 0xFF) ^ 0x62)
    lk_4 = TBL1[((b328[235] & 0x3F) ^ 0x14)]
    K[4] = ((((((k64[4] ^ 0x54) + 0xAC) & 0xFF) + ((((((k64[20] ^ 0x54) // 3) & (((t_18 & 0xFF) + 0xC9) & 0xFF)) | (((((((((0xA2 - ((((0x0A - (((((t_18 & 0xFF) * 2) & 0xFF) + 0x9E) & 0xFF)) & 0x3A) + (((t_18 & 0xFF) + 0x4F) & 0xFF)) & 0xFF)) & 0xAC) ^ 8) + 2) & 0xFF) ^ 0x12) + 2) & 0xFF) ^ 0x16)) + 0x54) & 0xFF)) & 0xFF) ^ 0x54)
    lk_5 = S[((((((lk_4 ^ 0x54) // 5) + 0xF0) + ((((((((k64[3] & k64[6]) ^ 0xF3) ^ ((k64[3] & lk_3) & 3)) ^ ((k64[6] & lk_3) & 3)) ^ (k64[3] & 0x34)) ^ (k64[6] & 0x58)) + 0x6F) + ((((((((k64[3] & k64[6]) ^ 0x1C) ^ ((k64[3] & lk_3) & 3)) ^ ((k64[6] & lk_3) & 3)) ^ (k64[3] & 0x34)) ^ (k64[6] & 0x58)) << 1) & 0xDE))) + 0x32) & 0x3F)]
    lk_6 = S[((b328[78] & 0x3F) ^ 0x14)]
    t_15 = (((((k64[3] & 0xB3) ^ 0x14) & (((((((((b328[106] ^ 0x4DC42692) << 6) & 0xFFFFFFFF) ^ 0x7109B180) + 0x5FF93B2) & 0xFFFFFFFF) ^ 0x5FF93B2) | ((b328[106] >> 2) ^ 0x15)) ^ 0x71372000)) | ((((((k64[3] & k64[42]) & 0xB3) ^ 0x14) ^ (k64[3] & 0x10)) ^ (k64[42] & 0x14)) | ((k64[42] ^ 0x54) & (((((((((b328[106] ^ 0x4DC42692) << 6) & 0xFFFFFFFF) ^ 0x7109B180) + 0x5FF93B2) & 0xFFFFFFFF) ^ 0x5FF93B2) | ((b328[106] >> 2) ^ 0x15)) ^ 0x71372400)))) + 0xBE2FFFDD)
    t_0 = t_15
    lk_7 = TBL1[(((0xE2 - (((0x7C600128 - ((t_0 + t_0) & 0xFFFFFFFF)) & 0xD2C8AE9C) + t_0)) & 0x3F) ^ 0x0E)]
    sc_1 = lk_7
    lk_8 = K[((b328[147] & 0x3F) ^ 0x14)]
    lk_9 = TBL1[((b328[138] & 0x3F) ^ 0x14)]
    t_1 = (((lk_9 ^ 0x54) * 0x67) - (((lk_9 ^ 0x54) * 0xCE) & 0x66))
    K[21] = ((lk_8 & 0x42) ^ ((((((((t_1 + 0x33) & 0xB1) ^ 0x81) - ((((t_1 + 0x33) & 0xFF) << 1) & 0x40)) & 0xFF) + 0x24) & 0xBF) ^ 0x80))
    lk_10 = S[((b328[92] & 0x3F) ^ 0x14)]
    lk_11 = TBL1[((b328[208] & 0x3F) ^ 0x14)]
    t_2 = ((((((((((((-((((0xCE << ((4 - lk_10) & 7)) & 0xFFFFFFFF) + ((0xCE << ((4 - lk_10) & 7)) & 0xFFFFFFFF)) & 0x68)) & 0xFF) + ((0xCE << ((4 - lk_10) & 7)) & 0xFF)) & 0xFF) + 0x34) & 0xFF) ^ 0x12) + ((0 - (((((((((-((((0xCE << ((4 - lk_10) & 7)) & 0xFFFFFFFF) + ((0xCE << ((4 - lk_10) & 7)) & 0xFFFFFFFF)) & 0x68)) & 0xFF) + ((0xCE << ((4 - lk_10) & 7)) & 0xFF)) & 0xFF) + 0x34) & 0x70) ^ 0x10) + (((((((-((((0xCE << ((4 - lk_10) & 7)) & 0xFFFFFFFF) + ((0xCE << ((4 - lk_10) & 7)) & 0xFFFFFFFF)) & 0x68)) & 0xFF) + ((0xCE << ((4 - lk_10) & 7)) & 0xFF)) & 0xFF) + 0x34) & 0x70) ^ 0x10)) & 0xFFFFFFFF)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x1356971) & 0xFFFFFFFF) ^ 0x3F6976)
    t_3 = ((((((t_2 + ((0 - ((t_2 + t_2) & 0x21419BC)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x115AACDE) & 0xFFFFFFFF) ^ ((0xCE >> ((lk_10 & 7) ^ 4)) ^ 0x1D76F48D)) ^ 0xD265872)
    S[60] = (((((((t_3 >> ((4 - lk_11) & 7)) + ((((t_3 >> ((4 - lk_11) & 7)) & 0x7E) * 0xFE) & 0xFF)) & 0xFF) + 0xFE) & 0xFF) ^ ((((((t_3 << ((lk_11 & 7) ^ 4)) & 0xFF) + ((((t_3 << ((lk_11 & 7) ^ 4)) & 0x6C) * 0xFE) & 0xFF)) & 0xFF) + 0xEC) & 0xFF)) ^ 0x44)
    lk_12 = K[((b328[43] & 0x3F) ^ 0x14)]
    lk_13 = S[((b328[59] & 0x3F) ^ 0x14)]
    lk_14 = TBL1[((b328[176] & 0x3F) ^ 0x14)]
    S[26] = ((((((((lk_13 & 0x8E) ^ 0x80) ^ (lk_14 & 0x71)) & (((k64[43] ^ 0x54) & (lk_12 ^ 0x16)) ^ 0x96)) ^ 0x2B) + 0x39) & 0xFF) ^ 0x54)
    B[105] = (((((b328[105] ^ 0x54) + 0xAC) + (0x14 - (b328[44] & 0x0B))) & 0xFF) ^ 0x54)
    B[109] = (((((b328[109] ^ 0x54) + 0xAC) + ((b328[160] ^ 0x2B) + 0xD5)) & 0xFF) ^ 0x54)
    S[48] = 0x54
    lk_15 = K[((b328[247] & 0x3F) ^ 0x14)]
    B[119] = (((((b328[119] ^ 0x54) + 0xAC) + ((((((b328[223] ^ 0xAB) & (lk_15 ^ 0xAB)) ^ 0xFF) * (((b328[223] ^ 0xAB) & (lk_15 ^ 0xAB)) ^ 0xFF)) * (((b328[223] ^ 0xAB) & (lk_15 ^ 0xAB)) ^ 0xFF)) + 0x54)) & 0xFF) ^ 0x54)
    lk_16 = K[((b328[219] & 0x3F) ^ 0x14)]
    lk_17 = TBL1[((lk_16 & 0x17) ^ 0x14)]
    S[21] = (lk_17 ^ 0x9B)
    t_4 = t_15
    lk_18 = K[(((0xE2 - (((0x7C600128 - ((t_4 + t_4) & 0xFFFFFFFF)) & 0xD2C8AE9C) + t_4)) & 0x3F) ^ 0x0E)]
    S[25] = (((((lk_18 ^ 0x2B) + 0xD5) + (((((b328[176] & 0xF4) ^ 0xA9) + 0xAB) + (((b328[176] << 1) & 0xE8) ^ 0xAC)) + 2)) & 0xFF) ^ 0x54)
    B[248] = 0x1D
    sc_2 = ((sc_0 & 0x3F) ^ 0x1D)
    lk_19 = TBL1[((sc_0 & 0x3F) ^ 0x1D)]
    B[149] = (((((b328[149] ^ 0x54) + 0xAC) + ((lk_19 ^ 0x54) + 0x55)) & 0xFF) ^ 0x54)
    lk_20 = TBL1[((b328[158] & 0x3F) ^ 0x14)]
    t_19 = ((((_rol8(b328[106], 6) & k64[3]) & 0xB3) ^ (((k64[3] & k64[42]) & 0xB3) ^ (((b328[106] << 6) & 0x40) ^ (((_rol8(b328[106], 6) ^ 1) & k64[42]) ^ 0xC9)))) + ((((_rol8(b328[106], 6) & k64[3]) << 1) & 0x22) ^ ((((k64[3] & k64[42]) << 1) & 0x22) ^ (((((b328[106] << 6) & 0x40) ^ (((_rol8(b328[106], 6) ^ 1) & k64[42]) ^ 0x14)) << 1) & 0xBA))))
    S[18] = ((((lk_20 ^ 0x54) & ((K[21] >> 1) ^ 0x2A)) | (((k64[3] & 1) ^ ((0x94 - (t_19 & 0xFF)) & 0xFF)) & ((lk_20 ^ 0x54) | ((K[21] >> 1) ^ 0x2A)))) ^ 0x54)
    lk_21 = K[((b328[120] & 0x3F) ^ 0x14)]
    B[108] = (b328[108] ^ (((((((k64[43] & lk_21) & 0xD9) ^ 4) ^ (k64[43] & 0x76)) ^ (lk_21 & 0x50)) >> 7) | (((((k64[43] ^ 0x72) & (lk_21 ^ 0x72)) << 1) & 0xFF) ^ 0x4C)))
    lk_22 = S[((b328[168] & 0x3F) ^ 0x14)]
    sc_3 = ((k64[3] & 1) ^ ((((t_19 & 0xFF) + 0x6B) & 0xFF) ^ 0xB1))
    t_5 = t_15
    lk_23 = S[(((0xE2 - (((0x7C600128 - ((t_5 + t_5) & 0xFFFFFFFF)) & 0xD2C8AE9C) + t_5)) & 0x3F) ^ 0x0E)]
    t_16 = ((((((((((((k64[32] & k64[54]) & lk_0) ^ 0x50) ^ ((k64[32] & k64[54]) & 0xEC)) ^ ((k64[32] & lk_0) & 0xEC)) ^ ((k64[54] & lk_0) & 0xAB)) ^ (k64[32] & 0x26)) ^ (k64[54] & 0xA8)) ^ (lk_0 & 0xA8)) << 1) & 0x7E) + (((((((((k64[32] & k64[54]) & lk_0) ^ 0x6F) ^ ((k64[32] & k64[54]) & 0xEC)) ^ ((k64[32] & lk_0) & 0xEC)) ^ ((k64[54] & lk_0) & 0xAB)) ^ (k64[32] & 0x26)) ^ (k64[54] & 0xA8)) ^ (lk_0 & 0xA8)))
    sc_4 = ((0xFB - (t_16 & 0xFF)) & 0xFF)
    lk_24 = K[((b328[184] & 0x3F) ^ 0x14)]
    t_6 = (t_15 & 0xFFFFFFFF)
    t_7 = ((((0x279457E2 - ((((0x7C600128 - ((t_6 + t_6) & 0xFFFFFFFF)) & 0xD2C8AE9C) + t_6) & 0xFFFFFFFF)) & 0xFFFFFFFF) ^ 0x4E) & 0xC2)
    t_20 = (((_rol8(b328[106], 6) & k64[3]) & 0xB3) ^ (((k64[3] & k64[42]) & 0xB3) ^ (((b328[106] << 6) & 0x40) ^ (((_rol8(b328[106], 6) ^ 1) & k64[42]) ^ 0xC9))))
    t_21 = (((((b328[106] << 6) & 0x40) ^ (((_rol8(b328[106], 6) ^ 1) & k64[42]) ^ 0x14)) << 1) & 0xBA)
    B[180] = ((((((b328[180] ^ 0x54) + 0xAC) & 0xFF) + (((((((((((lk_23 >> 1) ^ 0x2A) & ((k64[3] & 1) ^ ((((t_20 + ((((_rol8(b328[106], 6) & k64[3]) << 1) & 0x22) ^ (((((k64[3] & k64[42]) & 0xB3) << 1) & 0xBA) ^ t_21))) & 0xFF) + 0x6B) & 0xFF))) | t_7) - ((((((lk_23 >> 1) ^ 0x2A) & ((t_6 + 0x6B) & 0xFFFFFFFF)) | t_7) << 1) & 0xD6)) & 0xFF) + 0xEB) & 0xFF) ^ 0x14) + 0x55) & 0xFF)) & 0xFF) ^ 0x54)
    lk_25 = TBL1[((b328[32] & 0x3F) ^ 0x14)]
    K[45] = ((k64[45] ^ 0x54) ^ lk_25)
    lk_26 = TBL1[(b328[187] & 0x2B)]
    B[222] = lk_26
    sc_5 = ((((B[105] ^ ((((t_16 & 0xFF) + 4) & 0xFF) ^ 0xAB)) + 0x16) & 0xFF) ^ 0xCB)
    sc_6 = (((((B[105] ^ ((((t_16 & 0xFF) + 4) & 0xFF) ^ 0xAB)) + 0x16) & 0xFF) << 1) & 0x96)
    S[63] = 0x82
    t_22 = (((((k64[55] ^ 0x54) * 0x89) & 0xFFFFFFFF) >> 0x0B) & 0xFF)
    sc_7 = ((t_22 << 1) & 0x1C)
    lk_27 = TBL1[((b328[63] & 0x3F) ^ 0x14)]
    sc_8 = (t_22 ^ 0x6E)
    t_8 = ((((((((t_16 & 0xFF) + 4) & 0xFF) ^ 0x7BDFF680) + ((((0xFB - t_16) & 0x7F) * 2) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x84200981) & 0xFFFFFFFF)
    t_9 = ((((((((((t_8 * t_8) & 0xFFFFFFFF) * t_8) & 0xFFFFFFFF) + ((0 - ((((((t_8 * t_8) & 0xFFFFFFFF) * t_8) & 0xFFFFFFFF) + ((((t_8 * t_8) & 0xFFFFFFFF) * t_8) & 0xFFFFFFFF)) & 0x23298792)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0xC9) & 0xEE) ^ 0x37) + (((((((t_8 * t_8) & 0xFFFFFFFF) * t_8) & 0xFFFFFFFF) ^ 0x1194C3C9) >> 1) ^ 0xEC))
    sc_9 = t_9
    K[10] = ((((((k64[10] ^ 0x54) + 0xAC) & 0xFF) + ((((lk_19 & 0xC4) ^ ((lk_27 & 0x3B) ^ (((t_9 + 0x5B) & 0xFF) ^ 0xAB))) + 0x55) & 0xFF)) & 0xFF) ^ 0x54)
    lk_28 = S[((b328[130] & 0x3F) ^ 0x14)]
    B[177] = lk_28
    t_23 = (((((k64[17] & lk_5) & 0x8E) ^ 0x14) ^ (k64[17] & 0x15)) ^ (lk_5 & 4))
    lk_29 = TBL1[((((((lk_5 & 0x8E) ^ 0x15) & ((((lk_7 ^ 0x54) * (lk_6 ^ 0x54)) & 0xFFFFFFFF) ^ 0xBA5D000)) | (t_23 | ((k64[17] ^ 0x54) & ((((lk_7 ^ 0x54) * (lk_6 ^ 0x54)) & 0xFFFFFFFF) ^ 0xBA5D000)))) & 0x3F) ^ 0x35)]
    K[36] = (lk_29 ^ 0xFF)
    lk_30 = TBL1[((b328[73] & 0x3F) ^ 0x14)]
    lk_31 = K[((b328[147] & 0x3F) ^ 0x14)]
    S[53] = (((((((lk_31 ^ 0x54) // 5) & 0x0C) + ((((lk_30 & 0x33) ^ 0xBD) + 0x31) + ((lk_30 << 1) & 0x42))) + 0x53) & 0xFF) ^ 0x54)
    lk_32 = K[((b328[241] & 0x3F) ^ 0x14)]
    lk_33 = TBL1[((((lk_32 & sc_4) & 0x3F) ^ (lk_32 & 3)) ^ (sc_4 & 0x17))]
    sc_10 = lk_33
    K[0] = (((k64[0] ^ 0x54) ^ (k64[56] & 0xC8)) ^ (sc_1 & 0x37))
    K[62] = lk_29
    K[20] = ((B[109] ^ 0x54) ^ k64[20])
    lk_34 = K[((b328[94] & 0x3F) ^ 0x14)]
    t_10 = (((lk_34 >> 2) ^ 0x15) | (((((((lk_34 ^ 0x1815E069) << 6) & 0xFFFFFFFF) ^ 0x5780F40) + 0x2D1977A4) & 0xFFFFFFFF) ^ 0x2D1977A4))
    B[238] = ((((((((((_rol8(lk_34, 6) ^ 0x15) * (_rol8(lk_34, 6) ^ 0x15)) & 0xFF) * (_rol8(lk_34, 6) ^ 0x15)) & 0xFF) - ((((((t_10 * t_10) & 0xFFFFFFFF) * t_10) & 0x72) * 2) & 0xFF)) & 0xFF) + 0x72) & 0xFF) ^ 0x26)
    lk_35 = K[((b328[192] & 0x3F) ^ 0x14)]
    lk_36 = S[(sc_2 & 0x3F)]
    S[21] = (((((S[21] ^ 0x54) + 0xAC) + ((_maj(B[149], k64[57], lk_36) ^ 0x54) + 0x54)) & 0xFF) ^ 0x54)
    lk_37 = S[((b328[46] & 0x3F) ^ 0x14)]
    t_11 = ((((((((((((((lk_35 ^ 0x54) - ((lk_35 << 1) & 4)) & 0xFFFFFFFF) + (((lk_35 ^ 0x54) - ((lk_35 << 1) & 4)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0xF5DAF204) & 0xFFFFFFFF) ^ 0xF5DAF204) + ((0 - (((lk_35 << 2) & 0xC4) ^ 0x40)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x6F147063) & 0xFFFFFFFF) | 0x42) ^ 0x6F147021)
    K[27] = ((((((k64[27] ^ 0x54) + 0xAC) & 0xFF) + ((((((((((lk_35 << 1) & 0x42) | ((k64[55] ^ 0x54) & (((lk_35 << 1) & 0xBC) ^ 0xEA))) - (((((lk_35 << 1) & 0x42) | ((k64[55] ^ 0x54) & (((((t_11 + (((t_11 + t_11) & 0x560) ^ 0x7FB)) & 0xFFFFFFFF) + 0x6B3) & 0xFFFFFFFF) ^ 0x6B2))) << 1) & 0xC2)) & 0xFF) + 0x61) & 0xFF) ^ 0x61) + 0x54) & 0xFF)) & 0xFF) ^ 0x54)
    B[234] = ((b328[234] ^ 0x54) ^ lk_37)
    lk_38 = K[((lk_24 & 0x3F) ^ 0x19)]
    lk_39 = S[((b328[221] & 0x3F) ^ 0x14)]
    lk_40 = K[((b328[224] & 0x3F) ^ 0x14)]
    sc_11 = (((b328[58] << 1) & 0x32) ^ (((((((k64[57] & lk_39) & 0xC6) ^ 0x54) ^ ((k64[57] & lk_40) & 0xC6)) ^ ((lk_39 & lk_40) & 0xC6)) << 1) & 0xBE))
    lk_41 = TBL1[((b328[104] & 0x3F) ^ 0x14)]
    sc_12 = (lk_24 ^ 0x59)
    t_24 = (((k64[63] ^ 0xAB) & (lk_24 ^ 0x59)) | ((k64[63] ^ 0x54) & ((((b328[41] ^ 0x54) + 0xAC) + ((lk_41 ^ 0x54) + 0x54)) & 0xFF)))
    sc_13 = ((t_24 << 1) & 0x74)
    lk_42 = TBL1[((b328[113] & 0x3F) ^ 0x14)]
    S[31] = (((((((lk_42 ^ 0x49) ^ sc_0) >> ((b328[103] & 3) | 4)) ^ ((((lk_42 ^ 0x49) ^ sc_0) << ((4 - (b328[103] & 3)) & 0xFF)) ^ 0xFF)) + 0x8A) & 0xFF) ^ 0x54)
    lk_43 = TBL1[((b328[12] & 0x3F) ^ 0x14)]
    lk_44 = K[((b328[33] & 0x3F) ^ 0x14)]
    lk_45 = TBL1[((b328[162] & 0x3F) ^ 0x14)]
    lk_46 = K[((lk_24 & 0x3F) ^ 0x19)]
    sc_14 = lk_46
    sc_15 = (((lk_43 ^ 0x54) + 0x8C) & 0xFF)
    t_25 = (((((lk_4 ^ 0x54) // 5) + 0xF0) + (((k64[3] & lk_3) & 3) ^ (((k64[6] & lk_3) & 3) ^ ((((k64[3] ^ 0x58) & (k64[6] ^ 0x34)) ^ 0x0C) + 0x10)))) & 0xFF)
    t_17 = (((((k64[31] ^ 0x54) + 0xAC) & 0xFF) + ((((((((((((((lk_43 ^ 0x54) + 0xDB) & 0xFF) + 0x31) & 0x70) - (((((lk_43 ^ 0x54) + 0x0C) & 0xFF) << 1) & 0xA0)) & 0xFF) + 0x5E) & 0xFF) ^ 0x5E) | (((((lk_43 ^ 0x54) + 0x8C) & 0x8F) ^ 0x70) & t_25)) ^ 0x50) + 0x55) & 0xFF)) & 0xFF)
    K[31] = (t_17 ^ 0x54)
    B[115] = ((k64[60] & 0xC8) | 3)
    lk_47 = K[((b328[171] & 0x3F) ^ 0x14)]
    t_12 = t_17
    t_13 = (((((((t_12 - ((t_12 + t_12) & 0x110)) & 0xFFFFFFFF) + ((t_12 - ((t_12 + t_12) & 0x110)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x434C5510) & 0xFFFFFFFF) ^ 0x434C5510)
    K[26] = (((((((((t_12 * t_12) & 0xFF) * 4) & 0xFF) - ((((t_13 * t_13) & 0xFFFFFFFF) + ((t_13 * t_13) & 0xFFFFFFFF)) & 0x76)) & 0xFF) + 0xBB) & 0xFF) ^ 0xEF)
    lk_48 = K[((lk_24 & 0x3F) ^ 0x19)]
    lk_49 = K[((b328[23] & 0x3F) ^ 0x14)]
    t_26 = ((((lk_45 ^ 0x54) * (k64[31] ^ 0x54)) & 0x33) | (((((k64[7] & lk_44) & 0xCC) ^ 0x40) ^ (k64[7] & 0x8C)) ^ (lk_44 & 0x88)))
    sc_16 = ((t_26 << 1) & 0xF8)
    sc_17 = t_25
    sc_18 = ((b328[171] >> 1) ^ 0xFD)
    sc_19 = ((b328[171] & 0xAE) ^ 4)
    sc_20 = ((((b328[58] & 0x39) ^ (((((k64[57] & lk_39) & 0xC6) ^ 0xF4) ^ ((k64[57] & lk_40) & 0xC6)) ^ ((lk_39 & lk_40) & 0xC6))) + 1) & 0xFF)
    sc_21 = (t_24 ^ 0xC5)
    sc_22 = sc_14
    sc_23 = (t_26 ^ 0xFC)
    sc_24 = ((((((B[238] ^ 0x4C) & (k64[16] ^ 0x4C)) ^ 0x18) * ((lk_47 & 0xB3) ^ 0x10)) & 0xFF) ^ 0x7F)
    sc_25 = ((((((B[238] ^ 0x4C) & (k64[16] ^ 0x4C)) ^ 0x18) * ((lk_47 & 0xB3) ^ 0x10)) * 2) & 0xFF)
    B[200] = (b328[200] ^ (((k64[17] ^ 0xAB) & (((lk_49 ^ 0x54) * (lk_49 ^ 0x54)) & 0xFF)) | ((k64[17] ^ 0x54) & (((lk_48 ^ 0x54) * 0x79) & 0xFF))))
    K[5] = (((((b328[81] ^ 0x54) + 0xAC) + ((k64[5] ^ 0x54) + 0x54)) & 0xFF) ^ 0x54)
    M[0] = 0xFF
    M[1] = (((sc_15 + 0x35) & 0xFF) ^ 0x47)
    M[2] = 0x2B
    M[3] = 0x0E
    M[4] = (((sc_12 + 0x35) & 0xFF) ^ 0x47)
    M[5] = ((((sc_0 ^ 0x1D) + 0x35) & 0xFF) ^ 0x47)
    M[6] = ((((sc_22 ^ 0x54) + 0x35) & 0xFF) ^ 0x47)
    M[7] = (((sc_17 + 0x35) & 0xFF) ^ 0x47)
    M[8] = (((sc_24 + (sc_25 + 0xB6)) & 0xFF) ^ 0x47)
    M[9] = (((sc_9 + 0x10) & 0xFF) ^ 0xC7)
    M[10] = 0xE6
    M[11] = 0xAA
    M[12] = ((((sc_10 ^ 0x2C) + 0x35) & 0xFF) ^ 0x47)
    M[13] = 0x9A
    M[14] = 0xFD
    M[15] = (((sc_7 + (sc_8 + 0xC7)) & 0xFF) ^ 0x47)
    M[16] = 0x10
    M[17] = 0x5E
    t_14 = ((((((((lk_22 ^ 0xFFFFFFAB) * (lk_22 ^ 0xFFFFFFAB)) & 0xFFFFFFFF) * (lk_22 ^ 0xFFFFFFAB)) & 0x77) * 0xFE) + (((lk_22 ^ 0xAB) * (lk_22 ^ 0xAB)) * (lk_22 ^ 0xAB))) & 0xFF)
    M[18] = (((((t_14 + 0xC2) + ((0x2A - (((t_14 * 2) + 0x1A) & 0xFF)) & 0xEE)) + 0x2C) & 0xFF) ^ 0x47)
    M[19] = ((((-sc_11) + (sc_20 + (sc_5 + (sc_6 + 0xC9)))) & 0xFF) ^ 0x47)
    M[20] = (((sc_16 + (sc_23 + 0x39)) & 0xFF) ^ 0x47)
    M[21] = (((sc_4 + 0x35) & 0xFF) ^ 0x47)
    M[22] = 0x13
    M[23] = 0xDF
    M[24] = 0xE1
    M[25] = ((((sc_3 ^ 0x4E) + 0x35) & 0xFF) ^ 0x47)
    M[26] = 0x74
    M[27] = 0x0A
    M[28] = 0x42
    M[29] = (((sc_18 + (sc_19 + 0x73)) & 0xFF) ^ 0x47)
    M[30] = ((((-sc_13) + (sc_21 + 0xF6)) & 0xFF) ^ 0x47)
    M[31] = ((((((((lk_5 & 0x8E) ^ 0x15) & (((lk_7 ^ 0x54) * (lk_6 ^ 0x54)) & 0xFF)) | (t_23 | ((k64[17] ^ 0x54) & (((lk_7 ^ 0x54) * (lk_6 ^ 0x54)) & 0xFF)))) ^ 0x75) + 0x35) & 0xFF) ^ 0x47)
    return bytes(B), bytes(K), bytes(S), bytes(M)


def _stage2_core(b328: bytes, k64: bytes = K2_INIT) -> tuple[bytes, bytes, bytes, bytes]:
    if len(b328) != 328 or len(k64) != 64:
        raise ValueError("expected b328(328B), k64(64B)")
    B = bytearray(b328)
    K = bytearray(k64)
    S = bytearray(_S2_INIT)
    out = bytearray([0xC5] * 20)
    lk_0 = TBL2[((b328[250] & 0x3F) ^ 7)]
    lk_1 = TBL2[((lk_0 & 0x3F) ^ 7)]
    B[233] = (((((b328[233] ^ 0x47) + 0xB9) + ((((((((((b328[249] & k64[0]) & k64[49]) ^ 0x10) ^ ((b328[249] & k64[0]) & 0xB8)) ^ ((b328[249] & k64[49]) & 0x47)) ^ ((k64[0] & k64[49]) & 0x16)) ^ (k64[0] & 0x10)) ^ (k64[49] & 0x57)) | ((k64[49] ^ 0x47) & (lk_1 ^ 0x47))) + 0x47)) & 0xFF) ^ 0x47)
    lk_2 = TBL2[((b328[168] & 0x3F) ^ 7)]
    lk_3 = TBL2[((b328[38] & 0x3F) ^ 7)]
    B[103] = (b328[103] ^ ((((lk_3 ^ 0x38) + 0xC8) + ((((lk_2 & 0xBE) ^ 6) + ((lk_2 >> 1) ^ 0x7C)) + 0x59)) & 0xFF))
    K[58] = ((((k64[58] ^ 0x47) - (((((k64[58] << 1) & 0xFF) ^ 0x8E) + 0x32) & 0x8E)) + 0xE0) & 0xFF)
    lk_4 = K[((b328[46] & 0x3F) ^ 7)]
    lk_5 = S[((b328[153] & 0x3F) ^ 7)]
    lk_6 = TBL2[((b328[151] & 0x3F) ^ 7)]
    lk_7 = TBL2[((b328[251] & 0x3F) ^ 0x38)]
    B[154] = ((b328[154] ^ 0x47) ^ lk_7)
    lk_8 = S[((b328[114] & 0x3F) ^ 7)]
    B[34] = lk_8
    K[8] = (k64[8] ^ 0x42)
    lk_9 = S[((lk_8 & 0x3F) ^ 7)]
    lk_10 = TBL2[((b328[108] & 0x3F) ^ 7)]
    K[28] = (((((k64[28] ^ 0x47) + 0xB9) + (((((k64[34] & lk_10) & 0x10) ^ ((k64[34] & lk_9) & 0x10)) ^ ((lk_10 & lk_9) & 0x10)) + 0xF6)) & 0xFF) ^ 0x47)
    K[61] = ((k64[23] ^ 0x47) ^ k64[61])
    sc_0 = (((lk_5 & lk_6) & 0x11) ^ 0x19)
    S[49] = ((((((b328[124] & lk_5) & lk_6) & 0x11) ^ 0x7B) ^ ((lk_5 & lk_6) & 1)) ^ (b328[124] & 0x19))
    lk_11 = TBL2[((b328[61] & 0x3F) ^ 7)]
    t_0 = (((((((((lk_11 ^ 0x47) + 0xE7E962F7) & 0xFFFFFFFF) * 0xD5) & 0xFFFFFFFF) - (((((((lk_11 ^ 0x47) + 0xE7E962F7) & 0xFFFFFFFF) * 0x1AA) & 0xFFFFFFFF) + 0x15A150FA) & 0x961D90C4)) & 0xFFFFFFFF) + 0x55DF70DF) & 0xFFFFFFFF)
    t_1 = ((((((k64[31] & 0xBD) ^ 5) & (((lk_11 ^ 0x47) * 0xD5) & 0xFF)) | (((k64[31] & 0x31) ^ 1) | ((t_0 ^ 0x62) & 0x33))) - ((((((k64[31] & 0xBD) ^ 5) & (t_0 ^ 0x862)) | (((k64[31] & 0x31) ^ 1) | ((t_0 ^ 0x62) & 0x33))) << 1) & 0xBE)) & 0xFF)
    B[3] = ((((((b328[3] ^ 0x47) + 0xB9) & 0xFF) + (((((((((t_1 + 0x5F) & 0xFF) ^ 0x75) + 0x47) & 0xFF) + (((((t_1 * 2) & 0xFF) + 0xBE) & 0xFF) | 0x55)) & 0xFF) + 0xD7) & 0xFF)) & 0xFF) ^ 0x47)
    lk_12 = K[((b328[164] & 0x3F) ^ 7)]
    B[107] = (((((b328[107] ^ 0x47) + 0xB9) + (((lk_12 & 7) ^ (((((((b328[71] & k64[31]) & 0x2F) ^ 0xA6) ^ ((k64[31] & lk_12) & 0x2F)) ^ (b328[71] & 0x28)) + 0x47) + ((((k64[31] & lk_12) << 1) & 0x1C) ^ ((((b328[71] & k64[31]) << 1) & 0x1C) ^ (((b328[71] << 1) & 0x10) ^ 0xF3))))) + 0x20)) & 0xFF) ^ 0x47)
    B[214] = (((b328[111] & 0x5D) ^ 0xE7) ^ b328[214])
    lk_13 = TBL2[(((lk_5 & lk_6) & 0x11) ^ 0x19)]
    K[16] = (((((k64[16] ^ 0x47) + 0xB9) + ((lk_13 ^ 0x47) + 0x47)) & 0xFF) ^ 0x47)
    lk_14 = S[((b328[70] & 0x3F) ^ 7)]
    lk_15 = S[((b328[7] & 0x3F) ^ 7)]
    lk_16 = TBL2[((b328[75] & 0x3F) ^ 7)]
    K[4] = lk_16
    K[40] = (((((k64[40] ^ 0x47) + 0xB9) + (((((lk_14 & 0xAD) ^ 0x47) >> ((lk_15 & 3) ^ 3)) ^ (((lk_14 & 0xAD) ^ 0x47) << (((lk_15 & 3) + 5) & 7))) + 0x47)) & 0xFF) ^ 0x47)
    lk_17 = TBL2[((b328[111] & 0x3F) ^ 7)]
    K[35] = (((((k64[35] ^ 0x47) + 0xB9) + (0x47 - ((lk_17 & 0x6B) ^ 0xC3))) & 0xFF) ^ 0x47)
    lk_18 = S[((b328[202] & 0x3F) ^ 7)]
    K[11] = (((((k64[11] ^ 0x47) + 0xB9) + ((((((((((((k64[39] & k64[54]) & lk_18) ^ 0xF5) ^ ((k64[39] & k64[54]) & 0x0A)) ^ ((k64[39] & lk_18) & 0x47)) ^ ((k64[54] & lk_18) & 0x47)) ^ (k64[39] & 2)) ^ (k64[54] & 0x65)) ^ (lk_18 & 0x47)) + 0x47) - (((((((((((k64[39] & k64[54]) & lk_18) ^ 0x6F) ^ ((k64[39] & k64[54]) & 0x0A)) ^ ((k64[39] & lk_18) & 0x47)) ^ ((k64[54] & lk_18) & 0x47)) ^ (k64[39] & 2)) ^ (k64[54] & 0x65)) ^ (lk_18 & 0x47)) << 1) & 0xCA)) + 0x66)) & 0xFF) ^ 0x47)
    sc_1 = ((((b328[131] & 0x84) ^ 0xD1) + (((b328[131] >> 1) & 0x62) ^ 0x17)) & 0xFF)
    lk_19 = S[((b328[101] & 0x3F) ^ 7)]
    lk_20 = K[((b328[164] & 0x3F) ^ 7)]
    K[21] = b328[102]
    sc_2 = ((b328[226] & 0x1B) ^ 0xE7)
    sc_3 = (((b328[226] << 1) & 0x36) ^ 0xB1)
    lk_21 = K[((b328[83] & 0x3F) ^ 7)]
    S[51] = ((((((((lk_21 & 0x55) ^ 0x6F) + 3) + (((lk_21 << 1) & 0xAA) ^ 0x21)) + 0x81) - (((lk_21 << 1) & 0x8A) ^ 8)) + 0x47) & 0xFF)
    lk_22 = S[((b328[188] & 0x3F) ^ 7)]
    K[12] = (((((k64[12] ^ 0x47) + 0xB9) + ((lk_22 ^ 0x47) + 0x47)) & 0xFF) ^ 0x47)
    B[17] = (((((b328[148] ^ 0x47) + 0xB9) + ((b328[17] ^ 0x47) + 0x47)) & 0xFF) ^ 0x47)
    lk_23 = K[((b328[243] & 0x3F) ^ 7)]
    t_2 = ((((((((((k64[42] ^ 0x47) * (k64[42] ^ 0x47)) * (k64[42] ^ 0x47)) & 0xFF) ^ 0x90410CC0) + ((0 - (((((((k64[42] ^ 0x47) * (k64[42] ^ 0x47)) * (k64[42] ^ 0x47)) & 0xFF) ^ 0x90410CC0) + (((((k64[42] ^ 0x47) * (k64[42] ^ 0x47)) * (k64[42] ^ 0x47)) & 0xFF) ^ 0x90410CC0)) & 0x208002C8)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0xDED60164) & 0xFFFFFFFF) ^ 0x4E970DA4)
    S[6] = ((((((((-(((t_2 >> ((-((lk_23 ^ 0x47) // 3)) & 7)) + (t_2 >> ((-((lk_23 ^ 0x47) // 3)) & 7))) & 0x26)) & 0xFF) + ((t_2 >> ((-((lk_23 ^ 0x47) // 3)) & 7)) & 0xFF)) & 0xFF) + 0x93) & 0xFF) ^ ((((((t_2 << (((lk_23 ^ 0x47) // 3) & 7)) & 0xFF) + ((((t_2 << (((lk_23 ^ 0x47) // 3) & 7)) & 0x51) * 0xFE) & 0xFF)) & 0xFF) + 0xD1) & 0xFF)) ^ 5)
    B[142] = (b328[142] ^ 0xF7)
    lk_24 = K[((b328[23] & 0x3F) ^ 7)]
    B[176] = (((((b328[176] ^ 0x47) + 0xB9) + (0xF3 - (lk_24 & 0x28))) & 0xFF) ^ 0x47)
    B[147] = 0x5F
    lk_25 = TBL2[((((((lk_19 >> 1) ^ 0x98) & (lk_20 ^ 0xFC)) ^ 0x24) + 0x36) & 0x3F)]
    B[242] = 0x6A
    lk_26 = TBL2[((B[103] & 0x3F) ^ 7)]
    t_3 = ((((0 - ((((lk_25 << 2) ^ 0x1C) + ((lk_25 * 0xE0) + 0xE0)) & 0xFF)) & 0x80) + ((lk_25 ^ 0x47) * 0x6E)) & 0xFF)
    K[59] = ((((((k64[59] ^ 0x47) + 0xB9) & 0xFF) + (((((((((t_3 + 0x40) & 0x9E) ^ 0xD6) + 0x47) & 0xFF) + (((t_3 << 1) & 0x2C) ^ 0x42)) & 0xFF) + 0x49) & 0xFF)) & 0xFF) ^ 0x47)
    t_4 = (0xAF << (((((lk_26 ^ 0x47) >> ((b328[115] & 7) ^ 7)) ^ (((lk_26 ^ 0x47) << ((b328[115] + 1) & 7)) ^ 0xFF)) + 1) & 7))
    t_5 = (0xAF >> ((((lk_26 ^ 0x47) >> ((b328[115] & 7) ^ 7)) & 7) ^ (((lk_26 ^ 0x47) << ((b328[115] + 1) & 7)) & 7)))
    t_6 = ((((((-(((t_4 & 0xFFFFFFFF) + (t_4 & 0xFFFFFFFF)) & 0x48)) & 0xFF) + (t_4 & 0xFF)) & 0xFF) + 0x24) & 0xFF)
    K[57] = ((((((k64[57] ^ 0x47) + 0xB9) & 0xFF) + (((((((t_5 ^ (t_6 ^ 0x5F)) + 0x47) & 0xFF) + ((((t_6 ^ (t_5 ^ 0x4D)) << 1) & 0xF6) ^ 0xD2)) & 0xFF) + 0x85) & 0xFF)) & 0xFF) ^ 0x47)
    lk_27 = S[((b328[151] & 0x3F) ^ 7)]
    S[15] = (lk_27 ^ 0x44)
    K[17] = ((((k64[17] ^ 0x47) + 0xD3) & 0xFF) ^ 0x47)
    K[15] = (((((k64[15] ^ 0x47) + 0xB9) + ((((b328[173] ^ 0x38) + 0x81) * (b328[173] ^ 0x47)) + 0x47)) & 0xFF) ^ 0x47)
    lk_28 = S[((b328[67] & 0x3F) ^ 7)]
    lk_29 = TBL2[((b328[0] & 0x3F) ^ 7)]
    B[119] = ((b328[119] ^ 0x47) ^ lk_29)
    sc_4 = (((((k64[42] << 2) & 0x60) ^ (((lk_28 << 2) & 0x14) ^ 0x14)) + (((k64[42] << 1) & 0x74) ^ (((lk_28 << 1) & 0x8A) ^ 0xB5))) & 0xFF)
    K[46] = ((((((b328[125] & k64[54]) & 0xF7) ^ 0x47) ^ (b328[125] & 0x81)) ^ k64[46]) ^ (k64[54] & 0x89))
    K[57] = ((((K[57] ^ 0x47) - (((((K[57] << 1) & 0xFF) ^ 0x8E) + 0x20) & 0x8E)) + 0x57) & 0xFF)
    B[171] = 0xE5
    lk_30 = TBL2[(((((((k64[42] << 2) & 0x60) ^ (((lk_28 << 2) & 0x14) ^ 0x14)) + (((k64[42] << 1) & 0x74) ^ (((lk_28 << 1) & 0x8A) ^ 0xB5))) & 0xFF) + 0x17) & 0x3E)]
    K[40] = ((K[40] ^ 0x47) ^ lk_30)
    lk_31 = K[((sc_1 + 0x3A) & 0x26)]
    K[29] = (((((k64[29] ^ 0x47) + 0xB9) + (((((lk_31 << 1) ^ 0x72) + 0x47) + (((lk_31 << 2) & 0xF8) ^ 0x18)) + 4)) & 0xFF) ^ 0x47)
    lk_32 = TBL2[((b328[51] & 0x3F) ^ 7)]
    lk_33 = TBL2[((b328[108] & 0x3F) ^ 7)]
    K[15] = (((((K[15] ^ 0x47) + 0xB9) + ((((lk_33 ^ 0x47) // 3) & (((b328[61] & 0x19) ^ 0x47) ^ (lk_32 & 0xE6))) + 0x47)) & 0xFF) ^ 0x47)
    K[41] = (((((k64[23] ^ 0x38) + 0xC8) + ((k64[41] ^ 0x47) + 0xB9)) & 0xFF) ^ 0x47)
    lk_34 = K[((b328[45] & 0x3F) ^ 7)]
    lk_35 = K[((b328[46] & 0x3F) ^ 7)]
    K[5] = (((((lk_34 ^ 0x47) + 0xE7) * ((lk_35 >> 1) ^ 0x23)) & 0xFF) ^ 0x47)
    lk_36 = K[((b328[193] & 0x3F) ^ 7)]
    t_7 = ((((((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x4AF600F2) & 0xFFFFFFFF) | (((K[40] & 6) ^ 0x47) ^ (k64[6] & 0xF9))) + ((0 - (((((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x4AF600F2) & 0xFFFFFFFF) | (((K[40] & 6) ^ 0x47) ^ (k64[6] & 0xF9))) & 0x5C) + (((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x4AF600F2) & 0xFFFFFFFF) | (((K[40] & 6) ^ 0x47) ^ (k64[6] & 0xF9))) & 0x5C)) & 0xFFFFFFFF)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0xDC) & 0xF6)
    t_8 = (((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x521380F2) & 0xFFFFFFFF) & (((K[40] & 6) ^ 0x47) ^ (k64[6] & 0xF9))) | (((((((((((t_7 ^ 0x24) + ((0 - (((t_7 ^ 0x24) + (t_7 ^ 0x24)) & 0x164)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x2AE3DBA) & 0xFFFFFFFF) ^ 0x1AC7DAB) + ((0 - ((((((((t_7 ^ 0x24) + ((0 - (((t_7 ^ 0x24) + (t_7 ^ 0x24)) & 0x164)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x2AE3DBA) & 0xFFFFFFFF) ^ 0x1AC7DAB) + ((((((t_7 ^ 0x24) + ((0 - (((t_7 ^ 0x24) + (t_7 ^ 0x24)) & 0x164)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x2AE3DBA) & 0xFFFFFFFF) ^ 0x1AC7DAB)) & 0x2008F6C)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x1D94F7B6) & 0xFFFFFFFF) ^ 0x57))
    sc_5 = (((((((((lk_36 ^ 0x38) + 0x9A) & 0xFF) & (((K[40] & 6) ^ 0x47) ^ (k64[6] & 0xF9))) | ((((t_7 ^ 0x16) + 0x88) & 0xFF) ^ 0x4A)) - ((t_8 + t_8) & 0x7A)) & 0xFF) + 0x3D) & 0xFF)
    t_9 = ((((((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x4AF600F2) & 0xFFFFFFFF) | ((k64[6] & 0xF9) ^ 0x47)) + ((0 - (((((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x4AF600F2) & 0xFFFFFFFF) | ((k64[6] & 0xF9) ^ 0x47)) & 0x5C) + (((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x4AF600F2) & 0xFFFFFFFF) | ((k64[6] & 0xF9) ^ 0x47)) & 0x5C)) & 0xFFFFFFFF)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0xDC) & 0xF6)
    t_10 = ((((((t_9 ^ 0x24) + ((0 - (((t_9 ^ 0x24) + (t_9 ^ 0x24)) & 0x164)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x2AE3DBA) & 0xFFFFFFFF) ^ 0x1AC7DAB)
    t_11 = (((((((((lk_36 ^ 0x1122057) + 0xB3F7DF17) & 0xFFFFFFFF) - (((lk_36 ^ 0x47) + (lk_36 ^ 0x47)) & 0xFFFFFFDE)) & 0xFFFFFFFF) + 0x521380F2) & 0xFFFFFFFF) & ((k64[6] & 0xF9) ^ 0x47)) | (((((t_10 + ((0 - ((t_10 + t_10) & 0x2008F6C)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x1D94F7B6) & 0xFFFFFFFF) ^ 0x57))
    K[36] = ((k64[31] & 3) ^ ((((((((((((((((lk_36 ^ 0x38) + 0x9A) & 0xFF) & ((k64[6] & 0xF9) ^ 0x47)) | ((((t_9 ^ 0x16) + 0x88) & 0xFF) ^ 0x4A)) - ((t_11 + t_11) & 0x7A)) & 0xFF) + 0x3D) & 0x78) ^ 0x10) + 0x85) & 0xFF) ^ 0x75) + 0x81) & 0x78) ^ 0xC8))
    lk_37 = S[((b328[97] & 0x3F) ^ 7)]
    B[73] = ((0x47 - (((0 - ((((lk_37 ^ 0x47) // 3) << 3) & 0xFF)) & 0x88) + (((lk_37 ^ 0x47) // 3) * 4))) & 0xFF)
    S[59] = b328[32]
    lk_38 = TBL2[((b328[100] & 0x3F) ^ 7)]
    S[50] = (((0xC2 - (((b328[248] & 1) ^ 0x69) & (((b328[29] ^ 0x47) >> ((lk_38 & 7) ^ 7)) ^ (((b328[29] ^ 0x47) << ((lk_38 + 1) & 7)) & 0xFF)))) & 0xFF) ^ 0x47)
    lk_39 = TBL2[((b328[229] & 0x3F) ^ 7)]
    K[39] = ((k64[39] ^ 0x47) ^ lk_39)
    lk_40 = S[((b328[237] & 0x3F) ^ 7)]
    lk_41 = S[((b328[35] & 0x3F) ^ 7)]
    B[61] = ((((((lk_40 & lk_41) & 0x99) ^ 0x67) ^ b328[61]) ^ (lk_40 & 0x1F)) ^ (lk_41 & 0x19))
    sc_6 = (((((b328[248] << 1) & 0x82) ^ 0x96) + ((b328[248] & 0x51) | 0xA4)) & 0xFF)
    S[8] = 0x2D
    sc_7 = ((0xA9 >> (((lk_4 ^ 0x47) // 5) & 7)) ^ (((0xA9 << ((-((lk_4 ^ 0x47) // 5)) & 7)) & 0xFF) ^ 0xDA))
    K[6] = (((((k64[6] ^ 0x47) + 0xB9) + ((((((0xA9 >> (((lk_4 ^ 0x47) // 5) & 7)) & 0x52) ^ ((((0xA9 << ((-((lk_4 ^ 0x47) // 5)) & 7)) & 0x52) ^ 0xBD) + 0xDC)) ^ 0x66) * 0x91) + 0x47)) & 0xFF) ^ 0x47)
    lk_42 = S[((b328[248] & 0x11) ^ 0x0B)]
    lk_43 = TBL2[((b328[120] & 0x3F) ^ 7)]
    S[52] = (((0xAE - (((k64[23] ^ 0xB8) & (((((b328[63] & k64[33]) ^ 0x47) ^ (k64[33] & lk_43)) ^ (b328[63] & 0xB8)) ^ (lk_43 & 0x47))) | ((k64[23] ^ 0x47) & ((((b328[88] ^ 0x38) + 0xC8) + ((lk_42 ^ 0x47) + 0xB9)) & 0xFF)))) & 0xFF) ^ 0x47)
    K[43] = ((b328[27] & 0x10) | 0x87)
    t_12 = (((((((((((0xA9 >> (((lk_4 ^ 0x47) // 5) & 7)) ^ (((0xA9 << ((-((lk_4 ^ 0x47) // 5)) & 7)) & 0xFF) ^ 0x0E)) ^ 0xBDFB9B1C) + (((((0xA9 >> (((lk_4 ^ 0x47) // 5) & 7)) ^ (((0xA9 << ((-((lk_4 ^ 0x47) // 5)) & 7)) & 0xFF) ^ 0xDA)) & 0xFFFFFFC8) * 2) & 0xFFFFFFFF)) & 0xFFFFFFFF) + (b328[6] ^ 0x47)) & 0xFFFFFFFF) - (((b328[6] ^ 0x47) + (b328[6] ^ 0x47)) & 0xFFFFFFFF)) & 0xFFFFFFFF) + 0x42046438) & 0xFFFFFFFF)
    t_13 = (((b328[6] ^ 0x38) + 0xC8) + ((((0xA9 >> (((lk_4 ^ 0x47) // 5) & 7)) ^ ((0xA9 << ((-((lk_4 ^ 0x47) // 5)) & 7)) ^ 0x12)) + ((((0xA9 >> (((lk_4 ^ 0x47) // 5) & 7)) ^ (((0xA9 << ((-((lk_4 ^ 0x47) // 5)) & 7)) & 0xFF) ^ 0xDA)) << 1) & 0x90)) + 0xF1))
    t_14 = (((t_13 * t_13) * t_13) - (((((t_12 * t_12) & 0xFFFFFFFF) * t_12) & 0x72) * 2))
    sc_8 = ((((t_14 & 0xFF) + 0x72) & 0xFF) ^ 0x0D)
    sc_9 = ((((((t_14 & 0xFF) * 2) & 0xFF) + 0xE4) & 0xFF) ^ 0xE4)
    out[0] = ((sc_8 + ((sc_9 + 0x52) & 0xFF)) & 0xFF)
    out[1] = 0x87
    out[2] = ((sc_7 + 0xC5) & 0xFF)
    out[3] = 0x95
    out[4] = 0xD9
    out[5] = 0xF5
    out[6] = 0x67
    out[7] = 0x50
    out[8] = ((sc_1 + 0x3F) & 0xFF)
    out[9] = ((sc_4 + 0x9C) & 0xFF)
    out[10] = 0x7F
    out[11] = ((sc_0 + 0xC5) & 0xFF)
    out[12] = 0x98
    out[13] = 0xDE
    out[14] = 0xBE
    out[15] = 0x59
    out[16] = 0xC1
    out[17] = 8
    out[18] = 0xB9
    out[19] = 0x24
    out[0] = ((out[0] + 0x86) & 0xFF)
    out[1] = 0xE0
    out[2] = ((out[2] + 0x6E) & 0xFF)
    out[3] = 0x3F
    out[4] = 0xC7
    out[5] = ((sc_6 + 0x86) & 0xFF)
    out[6] = 0xD6
    out[7] = 0xB1
    out[8] = ((out[8] + ((sc_2 + ((sc_3 + 0x3F) & 0xFF)) & 0xFF)) & 0xFF)
    out[9] = ((out[9] + 0x2A) & 0xFF)
    out[10] = (((sc_5 ^ 0x6A) + 0xFF) & 0xFF)
    out[11] = ((out[11] + 0x68) & 0xFF)
    return bytes(B), bytes(K), bytes(S), bytes(out)


def f1_digest20(android_id: str) -> bytes:
    """Compute the full 20-byte digest produced by the key engine routine for a 16-hex ASCII android_id."""
    if not isinstance(android_id, str) or len(android_id) == 0:
        raise ValueError("android_id must be a non-empty ASCII string")
    aid_bytes = android_id.encode("ascii")

    # Stage 1: aid -> intermediate buffer M of length N (80..200)
    n_out = _calc_n(aid_bytes)
    b1_in = _mix_1312(aid_bytes, 0x54)
    b1, k1, s1, m_raw = _stage1_core(b1_in, n_out, K1_INIT)
    m = bytearray(m_raw)
    _absorb_xor(m, s1, k1, b1, 0x54)
    m_plain = _diffuse_256_stage1(m)

    # Stage 2: M -> 20-byte output digest (first 18 bytes = F1)
    b2_in = _mix_1312(m_plain, 0x47)
    b2, k2, s2, out_raw = _stage2_core(b2_in, K2_INIT)
    out = bytearray(out_raw)
    _absorb_xor(out, s2, k2, b2, 0x47)
    return _diffuse_256_stage2(out)


def f1(android_id: str) -> bytes:
    """Return the 18-byte F1 (GUID segment 1) for a 16-hex ASCII android_id."""
    return f1_digest20(android_id)[:18]
