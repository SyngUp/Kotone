# SPC v2 binary format reference

This document describes the wire format that kotone produces and parses. Every
value below is mirrored in code (see `kotone/container.py` and
`kotone/tllv.py`) so the two can be cross-checked.

All integers are big-endian unless stated otherwise.

## 1. Container

```
offset  size  field
0x000      4  version        = 2 (uint32)
0x004      4  reserved       = 0 (uint32)
0x008     16  dataIV         AES-128-CBC IV
0x018    256  wrappedKey     RSA-2048-OAEP(SHA-256 / MGF1-SHA256 / empty label) over the 16-byte SPCK
0x118     20  certHash       SHA-1 of the DER encoding of the leaf certificate
0x12C      4  payloadLength  byte length of the encrypted payload (uint32)
0x130      N  payload        AES-128-CBC(SPCK, dataIV) over the plaintext TLLV stream
```

Invariants:

- `totalLength = 304 + payloadLength` and `payloadLength % 16 == 0`.
- The payload is AES-CBC over an already 16-byte-aligned plaintext, so **no
  extra PKCS#7 block is appended**. A payload that is not a positive multiple of
  16 is rejected rather than padded.
- `wrappedKey` is always 256 bytes; OAEP uses a fresh random salt per call.

## 2. TLLV block

```
offset  size  field
0x00       8  tag      uint64
0x08       4  total    uint32; byte length of value + padding; total % 16 == 0
0x0C       4  vlen     uint32; byte length of value; vlen <= total
0x10     vlen value
        total-vlen padding (random)
```

`total` excludes the 16-byte header. The stream is a flat concatenation of such
blocks; the reader walks it by adding `16 + total` each step.

## 3. Semantic tags (emission order)

The stream carries 19 semantic TLLVs in this exact order, separated by gap blocks
of random padding/decoy TLLVs.

| # | Tag | Name | Value |
|---|-----|------|-------|
| 0 | 0xB18EE16EA50F6C02 | SecurityLevelReport | 20 B constant |
| 1 | 0x89C90F12204106B2 | AntiReplaySeed | 16 B random |
| 2 | 0x1BF7F53F5D5D5A1F | AssetID | keyUri UTF-8 |
| 3 | 0x47AA7AD3440577DE | TransactionID | 8 B random |
| 4 | 0x5D81BCBCC7F61703 | ProtocolVersionUsed | 4 B = 1 |
| 5 | 0x67B8FB79ECCE1A13 | ProtocolVersionsSupported | 4 B = 1 |
| 6 | 0x90AC153DACFF0416 | ExtClientVersion | 16 B = (1, 10) |
| 7 | 0x82C2A59E989CD817 | ExtDeviceAuthBlock | 8 B header + 80 B body |
| 8 | 0x19F9D4E5AB7609CB | ReturnRequest | 24 B fixed tags + 5 x 8 B decoy tags |
| 9 | 0xABB0256A31843974 | StreamingIndicator | 8 B random |
| 10 | 0xA8F47E43AF7E84E8 | ExtBuildCapability | 8 B constant |
| 11 | 0xEB8EFDF2B25AB3A0 | MediaPlaybackState | now(u32) + state(u32) + movieId(u64) |
| 12 | 0xC392EC5891EFA7D0 | ExtSessionNonce | 8 B random |
| 13 | 0x77966DE1DC1083AD | OfflineSync | version(u32)=0 + 36 B |
| 14 | 0x9C02AF3253C07FB2 | ClientCapabilities | 16 B constant |
| 15 | 0xD43FC6ABC596AAE7 | DeviceInfo | 16 B constant |
| 16 | 0xB349D4809E910687 | SessionKeyR1Integrity | 16 B |
| 17 | 0x3D1A10B8BFFAC2EC | SessionKeyR1 | 112 B |
| 18 | 0x71B5595AC1521133 | R2 | 21 B |

Blocks 16-18 form the session-key segment; the first 16 form segment 1.

## 4. ExtDeviceAuthBlock body (80 B, encrypted)

Plaintext, before AES-128-CBC(K_EXT, IV_EXT):

```
[0:16]   nonce16     session random
[16:24]  const8      0a 0e 00 00 00 00 00 06
[24:44]  certHash    SHA-1(leaf DER)
[44:48]  tail_len    uint32 = 32
[48:80]  tail32      session random
```

The tag value is an 8-byte header (uint32 version = 2, uint32 body length = 0x50)
followed by these 80 encrypted bytes.

## 5. SessionKeyR1 (112 B)

```
[0:16]    IV
[16:112]  AES-128-CBC(DASk, IV) over SK(16) || HU(20) || R1(44) || Integrity(16)
```

`DASk = D(R2)` is derived in pure Python (see `session_key.py`): a SHA-1 based
16-byte stage, a 47-round 16-lane S-box state machine, and an AES-128-ECB stage,
combined by XOR. `SessionKeyR1Integrity` is the trailing 16 bytes of the
plaintext, duplicated into its own TLLV.

## 6. OfflineSync

`version` (uint32) is 0 and the remaining 36 bytes are DRBG output. The full
40-byte field is what the client emits under "no offline slot requested".

## 7. movieId (KDGenMovieId)

An MT19937 variant (N=624, M=397, standard tempering) that performs a full
624-word twist before every 32-bit word extraction. Each extracted word is split
into 4 bytes, each byte XORed with 0x47; a zero result is rejected and the byte
never appears. Eight accepted bytes form a big-endian uint64, so a valid movieId
contains no 0x00 byte.

## 8. Padding and decoy sampling

These are the recovered sampling rules used to build a plausible layout; they
are not part of the container contract, but reproducing them keeps fabricated
streams close to observed ones:

- Semantic trailing padding: `pad = (16 - vlen % 16) + 16 * (r % 12)`.
- Inter-semantic gap: budget `= 16 * (r % 25)`; if it cannot hold a minimal
  32-byte block the gap is empty; otherwise blocks are carved from the budget
  while a shared remainder `rem = r % 16` is applied to every block.
- At least five padding/decoy blocks are placed before ReturnRequest.

Exact byte distributions depend on the random source; kotone exposes
`StreamLayout` so a caller can pin a fully explicit layout when byte alignment
`StreamLayout` so a caller can pin a fully explicit layout when byte alignment
against a captured dump is required.

## 9. GUID

A GUID is a 111-character, six-segment, dot-separated identifier:

```
F1(36 hex) . F2(14) . F3(14) . F4(14) . F5(14) . F6(14)
```

- F1 = G(android_id): 18-byte digest from the device key engine's two-stage byte
  function (see `kotone/_guid_f1.py`), rendered as 36 hex characters.
- F2 = a 7-byte constant (14 hex characters); kotone's default is
  `00000000000000`, and `97cccc9966e22c` is the value observed on the verified
  device. The service validates only the 14-character length, so F2 and F3 accept
  any 14 printable ASCII characters other than '.'.
- F3 = a config string, normally 14 zeros.
- F4 = sha1(android_id as ASCII)[-14:].
- F5, F6 = 14 zeros each.

The android_id is consumed as raw ASCII, so hex case is significant.
