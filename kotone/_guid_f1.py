"""Pure-Python implementation of GUID segment F1 = G(android_id).

Implements the two-stage byte digest found at RVA 0x2f6380 of the device key
engine's native library. Stage 1 maps the 16-byte ASCII android_id to a
variable-length intermediate buffer
(N = 80 + (5 - sum(aid[i % 16] for i in range(371))) % 121); Stage 2 maps that
buffer to a 20-byte digest whose first 18 bytes are F1.

Each stage's straight-line kernel (_stage1_core / _stage2_core) is the
deobfuscated, bit-exact equivalent of the original MBA-obfuscated disassembly
in the unmasked byte domain (cancelling the redundant Stage 1 0x54 / 0x47 and
Stage 2 0x47 XOR masks), preserving all public constants and interfaces.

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

_K1_PLAIN = bytes(x ^ 0x54 for x in K1_INIT)
_T1_PLAIN = bytes(x ^ 0x54 for x in TBL1)
_S1_PLAIN = bytes(x ^ 0x54 for x in _S1_INIT)

_K2_PLAIN = bytes(x ^ 0x47 for x in K2_INIT)
_T2_PLAIN = bytes(x ^ 0x47 for x in TBL2)
_S2_PLAIN = bytes(x ^ 0x47 for x in _S2_INIT)


def _rol8(x: int, r: int) -> int:
    r &= 7
    return ((x << r) | (x >> ((8 - r) & 7))) & 0xFF


def _ror8(x: int, r: int) -> int:
    r &= 7
    return ((x >> r) | (x << ((8 - r) & 7))) & 0xFF


def _rol8_nz(x: int, r: int) -> int:
    r &= 7
    return _rol8(x, r) if r else 0


def _ror8_nz(x: int, r: int) -> int:
    r &= 7
    return _ror8(x, r) if r else 0


def _maj(a: int, b: int, c: int) -> int:
    return (a & b) | (c & (a | b))


def _mux(sel: int, a: int, b: int) -> int:
    return (sel & a) | (~sel & b)


def _calc_n(aid_bytes: bytes) -> int:
    total = sum(aid_bytes[i % len(aid_bytes)] for i in range(371))
    return 80 + (5 - total) % 121


def _mix_1312(inp: bytes, xor_mask: int = 0) -> bytes:
    n = len(inp)
    b = [inp[i % n] for i in range(328)]
    for i in range(1312):
        idx = i % 328
        a = _rol8(b[(idx + 315) % 328], 3)
        c = _rol8(b[(idx + 271) % 328], 5)
        d = _ror8(b[(idx + 173) % 328], 1)
        b[idx] = ((a ^ b[idx]) + c - d) & 0xFF
    return bytes(x ^ xor_mask for x in b) if xor_mask else bytes(b)


def _absorb_xor(
    out: bytearray,
    S: bytes | bytearray,
    K: bytes | bytearray,
    B: bytes | bytearray,
    mask: int = 0,
) -> None:
    n = len(out)
    if mask:
        for arr in (S, K, B):
            for i, v in enumerate(arr):
                out[i % n] ^= v ^ mask
    else:
        for arr in (S, K, B):
            for i, v in enumerate(arr):
                out[i % n] ^= v


def _diffuse_256_stage1(m_in: bytearray) -> bytes:
    n = len(m_in)
    m = bytearray(m_in)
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


def _stage1_core(
    b328: bytes,
    n_out: int,
    k64: bytes = _K1_PLAIN,
) -> tuple[bytes, bytes, bytes, bytes]:
    if len(b328) != 328 or len(k64) != 64 or not (80 <= n_out <= 200):
        raise ValueError("expected b328(328B), k64(64B), n_out in [80, 200]")
    B = bytearray(b328)
    K = bytearray(k64)
    S = bytearray(_S1_PLAIN)
    M = bytearray([0x35] * n_out)

    lk_0 = S[b328[63] & 0x3F]
    B[69] = 0xB4
    lk_1 = K[b328[114] & 0x3F]
    S[58] = (b328[92] >> 1) ^ ((lk_1 * 3) & 0xFF) ^ 0x61
    lk_2 = S[b328[247] & 0x3F]
    K[30] = k64[30] ^ ((lk_2 * lk_2 * lk_2 * k64[40]) & 0xFF)
    lk_3 = _T1_PLAIN[b328[17] & 0x3F]
    t_18 = ((k64[34] & 0xCF) ** 2) & 0xFF
    sc_0 = (0x36 - t_18) & 0xFF
    lk_4 = _T1_PLAIN[b328[235] & 0x3F]
    K[4] = (k64[4] + _mux((t_18 + 0xC9) & 0xFF, k64[20] // 3, 0xAC)) & 0xFF
    t_25 = (
        (lk_4 // 5)
        + ((((k64[3] ^ 0x0C) & (k64[6] ^ 0x60)) ^ 0x0C) ^ (((k64[3] ^ k64[6]) & lk_3) & 3))
    ) & 0xFF
    lk_5 = S[t_25 & 0x3F]
    lk_6 = S[b328[78] & 0x3F]
    v_15 = (0xB7 - _maj((k64[3] & 0xB3) | 4, k64[42], _rol8(b328[106], 6))) & 0xFF
    lk_7 = _T1_PLAIN[v_15 & 0x3F]
    lk_8 = K[b328[147] & 0x3F]
    lk_9 = _T1_PLAIN[b328[138] & 0x3F]
    K[21] = (lk_8 & 0x42) ^ ((lk_9 * 0x67) & 0xB1)
    lk_10 = S[b328[92] & 0x3F]
    lk_11 = _T1_PLAIN[b328[208] & 0x3F]
    S[60] = _rol8_nz(_ror8_nz(0xCE, lk_10), lk_11) ^ 2
    lk_12 = K[b328[43] & 0x3F]
    lk_13 = S[b328[59] & 0x3F]
    lk_14 = _T1_PLAIN[b328[176] & 0x3F]
    S[26] = (
        (((_mux(0x8E, lk_13, lk_14) ^ 0xD4) & ((k64[43] & (lk_12 ^ 0x42)) ^ 0x96)) ^ 0x2B)
        + 0x39
    ) & 0xFF
    B[105] = (b328[105] + 0xC0 - (b328[44] & 0x0B)) & 0xFF
    B[109] = (b328[109] - b328[160]) & 0xFF
    S[48] = 0x00
    lk_15 = K[b328[247] & 0x3F]
    B[119] = (b328[119] + ((b328[223] | lk_15) ** 3)) & 0xFF
    lk_16 = K[b328[219] & 0x3F]
    S[21] = _T1_PLAIN[lk_16 & 0x17] ^ 0x9B
    lk_18 = K[v_15 & 0x3F]
    S[25] = ((b328[176] & 0xF4) - lk_18 + 2) & 0xFF
    B[248] = 0x49
    lk_19 = _T1_PLAIN[sc_0 & 0x3F]
    B[149] = (b328[149] + lk_19 + 1) & 0xFF
    lk_20 = _T1_PLAIN[b328[158] & 0x3F]
    S[18] = _maj(lk_20, K[21] >> 1, v_15)
    lk_21 = K[b328[120] & 0x3F]
    B[108] = b328[108] ^ _rol8(_maj(k64[43], lk_21, 0x26), 1)
    lk_22 = S[b328[168] & 0x3F]
    lk_23 = S[v_15 & 0x3F]
    sc_4 = (0xBC - _maj(k64[32] ^ 0x8D, _maj(k64[54], lk_0, 0xB8), 0x72)) & 0xFF
    lk_24 = K[b328[184] & 0x3F]
    B[180] = (b328[180] - _mux(v_15, 0xC2, lk_23 >> 1)) & 0xFF
    K[45] = k64[45] ^ _T1_PLAIN[b328[32] & 0x3F]
    B[222] = _T1_PLAIN[b328[187] & 0x2B]
    S[63] = 0xD6
    lk_27 = _T1_PLAIN[b328[63] & 0x3F]
    c_9 = (0x62 - ((sc_4 ** 3) >> 1)) & 0xFF
    K[10] = (k64[10] + (_mux(0xC4, lk_19, lk_27) ^ (c_9 ^ 0xFF)) + 1) & 0xFF
    B[177] = S[b328[130] & 0x3F]
    u_29 = _maj(k64[17], (lk_5 & 0x8E) | 0x11, (lk_7 * lk_6) & 0xFF) ^ 0x75
    lk_29 = _T1_PLAIN[u_29 & 0x3F]
    K[36] = lk_29 ^ 0xFF
    lk_30 = _T1_PLAIN[b328[73] & 0x3F]
    lk_31 = K[b328[147] & 0x3F]
    S[53] = (((lk_31 // 5) & 0x0C) + (lk_30 & 0x33) + 0x31) & 0xFF
    lk_32 = K[b328[241] & 0x3F]
    lk_33 = _T1_PLAIN[_maj(lk_32, sc_4, 3) & 0x3F]
    K[0] = k64[0] ^ (k64[56] & 0xC8) ^ (lk_7 & 0x37)
    K[62] = lk_29
    K[20] = B[109] ^ k64[20]
    lk_34 = K[b328[94] & 0x3F]
    B[238] = (_rol8(lk_34, 6) ** 3) & 0xFF
    lk_35 = K[b328[192] & 0x3F]
    lk_36 = S[sc_0 & 0x3F]
    S[21] = (S[21] + _maj(B[149], k64[57], lk_36)) & 0xFF
    B[234] = b328[234] ^ S[b328[46] & 0x3F]
    K[27] = (k64[27] + _maj((lk_35 << 1) & 0xFF, k64[55], 0x42)) & 0xFF
    lk_39 = S[b328[221] & 0x3F]
    lk_40 = K[b328[224] & 0x3F]
    lk_41 = _T1_PLAIN[b328[104] & 0x3F]
    sc_12 = lk_24 ^ 0x0D
    t_24 = _mux(k64[63], (b328[41] + lk_41) & 0xFF, sc_12)
    lk_42 = _T1_PLAIN[b328[113] & 0x3F]
    S[31] = (0x89 - _ror8(lk_42 ^ sc_0, 4 + (b328[103] & 3))) & 0xFF
    lk_43 = _T1_PLAIN[b328[12] & 0x3F]
    lk_44 = K[b328[33] & 0x3F]
    lk_45 = _T1_PLAIN[b328[162] & 0x3F]
    lk_46 = K[(lk_24 & 0x3F) ^ 0x0D]
    sc_15 = (lk_43 + 0x8C) & 0xFF
    K[31] = (k64[31] + (_maj(sc_15, t_25, 0x70) ^ 0x50) + 1) & 0xFF
    B[115] = (k64[60] & 0xC8) | 0x17
    lk_47 = K[b328[171] & 0x3F]
    K[26] = (4 * K[31] * K[31]) & 0xFF
    lk_48 = K[(lk_24 & 0x3F) ^ 0x0D]
    lk_49 = K[b328[23] & 0x3F]
    t_26 = ((lk_45 * k64[31]) & 0x33) | ((k64[7] | lk_44) & 0xC8) | ((~k64[7] & lk_44) & 4)
    B[200] = b328[200] ^ _mux(k64[17], (lk_48 * 0x79) & 0xFF, (lk_49 * lk_49) & 0xFF)
    K[5] = (b328[81] + k64[5]) & 0xFF

    M[0] = 0xB8
    M[1] = (sc_15 + 0x35) & 0xFF
    M[2] = 0x6C
    M[3] = 0x49
    M[4] = (sc_12 + 0x35) & 0xFF
    M[5] = (sc_0 + 0x35) & 0xFF
    M[6] = (lk_46 + 0x35) & 0xFF
    M[7] = (t_25 + 0x35) & 0xFF
    M[8] = (_maj(B[238], k64[16], 0x18) * (lk_47 & 0xB3) + 0x35) & 0xFF
    M[9] = (c_9 + 0x35) & 0xFF
    M[10] = 0xA1
    M[11] = 0xED
    M[12] = ((lk_33 ^ 0x78) + 0x35) & 0xFF
    M[13] = 0xDD
    M[14] = 0xBA
    M[15] = ((k64[55] // 15) + 0x35) & 0xFF
    M[16] = 0x57
    M[17] = 0x19
    M[18] = ((~lk_22) ** 3 + 0xEE) & 0xFF
    M[19] = (
        (B[105] ^ sc_4) - _mux(0x39, b328[58], _maj(k64[57], lk_39, lk_40)) + 0x4B
    ) & 0xFF
    M[20] = (t_26 + 0x35) & 0xFF
    M[21] = (sc_4 + 0x35) & 0xFF
    M[22] = 0x54
    M[23] = 0x98
    M[24] = 0xA6
    M[25] = (v_15 + 0x35) & 0xFF
    M[26] = 0x33
    M[27] = 0x4D
    M[28] = 0x05
    M[29] = (((b328[171] >> 1) ^ 0x57) + (b328[171] & 0xAE) + 0xF3) & 0xFF
    M[30] = (0xBB - t_24) & 0xFF
    M[31] = (u_29 + 0x35) & 0xFF
    return bytes(B), bytes(K), bytes(S), bytes(M)


def _stage2_core(
    b328: bytes,
    k64: bytes = _K2_PLAIN,
) -> tuple[bytes, bytes, bytes, bytes]:
    if len(b328) != 328 or len(k64) != 64:
        raise ValueError("expected b328(328B), k64(64B)")
    B = bytearray(b328)
    K = bytearray(k64)
    S = bytearray(_S2_PLAIN)

    lk_0 = _T2_PLAIN[b328[250] & 0x3F]
    lk_1 = _T2_PLAIN[lk_0 & 0x3F]
    B[233] = (
        b328[233] + _mux(k64[49], lk_1, _maj(b328[249], k64[0] ^ 0x51, 0x51))
    ) & 0xFF
    lk_2 = _T2_PLAIN[b328[168] & 0x3F]
    lk_3 = _T2_PLAIN[b328[38] & 0x3F]
    B[103] = b328[103] ^ (((lk_2 & 0xBE) + ((lk_2 >> 1) ^ 0x5F) - lk_3 + 0xA0) & 0xFF)
    K[58] = (k64[58] + 0x99) & 0xFF
    lk_4 = K[b328[46] & 0x3F]
    lk_5 = S[b328[153] & 0x3F]
    lk_6 = _T2_PLAIN[b328[151] & 0x3F]
    B[154] = b328[154] ^ _T2_PLAIN[~b328[251] & 0x3F]
    lk_8 = S[b328[114] & 0x3F]
    B[34] = lk_8
    K[8] = k64[8] ^ 0x42
    lk_9 = S[lk_8 & 0x3F]
    lk_10 = _T2_PLAIN[b328[108] & 0x3F]
    K[28] = (k64[28] + (_maj(k64[34], lk_10, lk_9) & 0x10) + 0xAF) & 0xFF
    K[61] = k64[23] ^ k64[61]
    sc_0 = (((lk_5 ^ 1) & (lk_6 ^ 1)) & 0x11) ^ 0x19
    S[49] = (b328[124] & sc_0) ^ 0x3D
    lk_11 = _T2_PLAIN[b328[61] & 0x3F]
    B[3] = (b328[3] - _maj(k64[31] & 0xBD, (lk_11 * 0xD5) & 0xFF, 0x33)) & 0xFF
    lk_12 = K[b328[164] & 0x3F]
    B[107] = (b328[107] - (_mux(k64[31], lk_12, b328[71]) & 0x2F) - 0x40) & 0xFF
    B[214] = (b328[111] & 0x5D) ^ 0xA2 ^ b328[214]
    K[16] = (k64[16] + _T2_PLAIN[sc_0]) & 0xFF
    lk_14 = S[b328[70] & 0x3F]
    lk_15 = S[b328[7] & 0x3F]
    K[4] = _T2_PLAIN[b328[75] & 0x3F]
    K[40] = (k64[40] + _ror8_nz((lk_14 & 0xAD) ^ 0x42, lk_15 & 3)) & 0xFF
    K[35] = (k64[35] - (_T2_PLAIN[b328[111] & 0x3F] & 0x6B) + 0x80) & 0xFF
    lk_18 = S[b328[202] & 0x3F]
    K[11] = (k64[11] - ((_mux(k64[39], lk_18 ^ 0x2A, 0x67) & k64[54]) ^ 0x2A)) & 0xFF
    sc_1 = ((((b328[131] & 0x84) | ((b328[131] >> 1) & 0x62)) ^ 0x24) + 0xE6) & 0xFF
    lk_19 = S[b328[101] & 0x3F]
    lk_20 = K[b328[164] & 0x3F]
    K[21] = b328[102]
    lk_21 = K[b328[83] & 0x3F]
    S[51] = (0x59 - (lk_21 & 0x55)) & 0xFF
    K[12] = (k64[12] + S[b328[188] & 0x3F]) & 0xFF
    B[17] = (b328[148] + b328[17]) & 0xFF
    lk_23 = K[b328[243] & 0x3F]
    S[6] = _rol8_nz((k64[42] ** 3) & 0xFF, lk_23 // 3)
    B[142] = b328[142] ^ 0xF7
    lk_24 = K[b328[23] & 0x3F]
    B[176] = (b328[176] + 0xAC - (lk_24 & 0x28)) & 0xFF
    B[147] = 0x18
    lk_25 = _T2_PLAIN[(((((lk_19 >> 1) ^ 0x3B) & (lk_20 ^ 0x3B)) ^ 0x24) + 0x36) & 0x3F]
    B[242] = 0x2D
    lk_26 = _T2_PLAIN[B[103] & 0x3F]
    K[59] = (k64[59] + ((lk_25 * 0x6E) & 0x9E) + 0x61) & 0xFF
    K[57] = (k64[57] + _ror8_nz(0xAF, _ror8_nz(lk_26, b328[115]) & 7) + 0x10) & 0xFF
    S[15] = S[b328[151] & 0x3F] ^ 0x44
    K[17] = (k64[17] + 0xD3) & 0xFF
    K[15] = (k64[15] - b328[173] * b328[173]) & 0xFF
    lk_28 = S[b328[67] & 0x3F]
    B[119] = b328[119] ^ _T2_PLAIN[b328[0] & 0x3F]
    sc_4 = ((((k64[42] << 1) & 0x74) | ((lk_28 << 1) & 0x8A)) + 0x3B) & 0xFF
    K[46] = k64[46] ^ _maj(b328[125] & 0xF7, k64[54], 0xCE)
    B[171] = 0xA2
    K[40] ^= _T2_PLAIN[(sc_4 + 0x17) & 0x3E]
    lk_31 = K[(sc_1 + 0x3A) & 0x26]
    K[29] = (k64[29] + lk_31 * 2) & 0xFF
    lk_32 = _T2_PLAIN[b328[51] & 0x3F]
    K[15] = (K[15] + ((lk_10 // 3) & _mux(0x19, b328[61], lk_32))) & 0xFF
    K[41] = (k64[41] - k64[23]) & 0xFF
    lk_34 = K[b328[45] & 0x3F]
    lk_35 = K[b328[46] & 0x3F]
    K[5] = ((lk_34 + 0xE7) * (lk_35 >> 1)) & 0xFF
    lk_36 = K[b328[193] & 0x3F]
    sc_5 = _maj((0x19 - lk_36) & 0xFF, _mux(6, K[40], k64[6]), 0xF6) ^ 0x3D
    K[36] = (k64[31] & 3) ^ (sc_5 & 0x78) ^ 0xEC
    B[73] = (-((S[b328[97] & 0x3F] // 3) * 4)) & 0xFF
    S[59] = b328[32]
    lk_38 = _T2_PLAIN[b328[100] & 0x3F]
    S[50] = (0xC2 - (((b328[248] & 1) ^ 0x68) & _ror8_nz(b328[29], lk_38))) & 0xFF
    K[39] = k64[39] ^ _T2_PLAIN[b328[229] & 0x3F]
    lk_40 = S[b328[237] & 0x3F]
    lk_41 = S[b328[35] & 0x3F]
    B[61] = b328[61] ^ (_maj(lk_40, lk_41 | 6, 0x18) | 0x60)
    S[8] = 0x6A
    rot_a9 = _ror8_nz(0xA9, lk_4 // 5)
    sc_7 = rot_a9 ^ 0xDA
    K[6] = (k64[6] + (((rot_a9 & 0x52) ^ 0xFF) * 0x91)) & 0xFF
    lk_42 = S[(b328[248] & 0x11) ^ 0x0A]
    lk_43 = _T2_PLAIN[b328[120] & 0x3F]
    S[52] = (
        0xAE - _mux(k64[23], (lk_42 - b328[88]) & 0xFF, _mux(k64[33], lk_43, b328[63]))
    ) & 0xFF
    K[43] = (b328[27] & 0x10) | 0xC0

    out = bytes([
        (((sc_7 - b328[6]) ** 3) + 0x57) & 0xFF,
        0xE0,
        (sc_7 + 0x33) & 0xFF,
        0x3F,
        0xC7,
        ((b328[248] & 0x51) + 0x7F) & 0xFF,
        0xD6,
        0xB1,
        (sc_1 - (b328[226] & 0x1B) + 0x19) & 0xFF,
        (sc_4 + 0xC6) & 0xFF,
        ((sc_5 ^ 0x6A) - 1) & 0xFF,
        (sc_0 + 0x2D) & 0xFF,
        0x98,
        0xDE,
        0xBE,
        0x59,
        0xC1,
        0x08,
        0xB9,
        0x24,
    ])
    return bytes(B), bytes(K), bytes(S), out


def f1_digest20(android_id: str) -> bytes:
    """Compute the full 20-byte digest produced by the key engine routine for a 16-hex ASCII android_id."""
    if not isinstance(android_id, str) or len(android_id) == 0:
        raise ValueError("android_id must be a non-empty ASCII string")
    aid_bytes = android_id.encode("ascii")

    # Stage 1: aid -> intermediate buffer M of length N (80..200)
    n_out = _calc_n(aid_bytes)
    b1_in = _mix_1312(aid_bytes)
    b1, k1, s1, m_raw = _stage1_core(b1_in, n_out)
    m = bytearray(m_raw)
    _absorb_xor(m, s1, k1, b1)
    m_plain = _diffuse_256_stage1(m)

    # Stage 2: M -> 20-byte output digest (first 18 bytes = F1)
    b2_in = _mix_1312(m_plain)
    b2, k2, s2, out_raw = _stage2_core(b2_in)
    out = bytearray(out_raw)
    _absorb_xor(out, s2, k2, b2)
    return _diffuse_256_stage2(out)


def f1(android_id: str) -> bytes:
    """Return the 18-byte F1 (GUID segment 1) for a 16-hex ASCII android_id."""
    return f1_digest20(android_id)[:18]
