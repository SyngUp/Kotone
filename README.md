# Kotone

**Offline SPC v2 container toolkit.** Build and parse the key-request payload a
client submits to a FairPlay Streaming (FPS) key service - in pure
Python, with no native library.

An SPC v2 message is a 304-byte header followed by an AES-128-CBC payload. The
payload is a TLLV stream made of 19 semantic fields plus a variable number of
padding/decoy blocks. kotone can assemble a structurally valid message from a
certificate bundle and, just as importantly, take one apart and explain every
byte.

The project is named after [Kotone Fujita (藤田ことね)](https://bangumi.tv/character/153577).

## Highlights

- **Complete pipeline, no native code.** Every layer - container, TLLV stream,
  session-key block, ExtDeviceAuthBlock, OfflineSync, padding layout - is
  implemented in Python. The only third-party dependency is `cryptography`.
- **Pure-Python D function.** The session-key block is derived with a
  from-scratch implementation of `DASk = D(R2)`; a pure-Python AES-128 fallback
  is included, so it also runs without pycryptodome.
- **Verified against the reference generator.** For identical inputs the output
  is byte-identical except the RSA-OAEP `wrappedKey`, whose salt is random by
  design.
- **Self-checking.** Generation refuses to emit a message that fails any of its
  three checks: container round-trip, SessionKeyR1 integrity, ExtDeviceAuthBlock
  decrypt.
- **Inspectable.** `kotone inspect` prints the header fields, the check results
  and every TLLV block.

- **GUID support.** `kotone guid` builds the 111-character device GUID from an
  android_id in pure Python (F1 = G(android_id), F4 = the SHA-1 tail), and
  `kotone parse-guid` splits or verifies one.

## Install

Requires Python 3.10+ and `cryptography`.

```
pip install .
# or, for development
pip install -e ".[dev]"
```

Running from a checkout without installing (from the project root):

```
python -m kotone selftest
```

## Quick start

You need an FPS certificate bundle (DER: either a single leaf certificate or a
concatenated bundle). This project ships none - supply your own
`fps_cert.der`.

Generate a message:

```
kotone generate \
  --cert fps_cert.der \
  --keyuri "skd://example.invalid/p1479599888/c6" \
  --adamid 1479599888 \
  --seed 7 \
  -o out.spc
```

Parse one, decrypting the payload with the matching private key or a known SPCK:

```
kotone inspect out.spc --cert fps_cert.der --private-key leaf_key.pem
```

Self-test with a throwaway certificate (no external files needed):

```
kotone selftest
```

## Library use

```python
from kotone import SpcRequest, generate, inspect_spc

cert_der = open("fps_cert.der", "rb").read()

request = SpcRequest(
    cert_der=cert_der,
    key_uri="skd://example.invalid/p1479599888/c6",
    adam_id=1479599888,
    now=1_700_000_000,
    seed=7,                      # deterministic build
)
result = generate(request)
open("out.spc", "wb").write(result.data)
print(result.summary["total_len"], "bytes,",
      result.summary["tllv_semantic_blocks"], "semantic blocks")

parsed = inspect_spc(result.data, expected_cert_der=cert_der, private_key=leaf_key)
for block in parsed["blocks"]:
    if block["is_semantic"]:
        print(block["name"], block["total"])
```

Lower layers are usable on their own: `kotone.build_tllv_stream`,
`kotone.parse_tllv_stream`, `kotone.build_spc`, `kotone.parse_spc`,
`kotone.dfunc`, `kotone.build_session_key_r1`,
`kotone.build_ext_device_auth_body`, `kotone.sample_default_layout`.

## GUID generation

kotone reproduces the device GUID offline. A GUID is 111 characters in six
dot-separated segments: F1 is derived from android_id, F2 can be derived from an
explicit MAC, F3 is a configurable serial segment, F4 is the SHA-1 tail of
android_id, and F5/F6 are zero-filled.

```sh
kotone guid 4b83c5e60a33f2d6
kotone guid 4b83c5e60a33f2d6 --mac 02:11:22:33:44:55 --json
kotone parse-guid "<guid>" --android-id 4b83c5e60a33f2d6
```

```python
from kotone import build_guid, f2_from_mac, parse_guid, verify_guid

f2 = f2_from_mac("02:11:22:33:44:55")       # "8a33621cf83e8c"
guid = build_guid("4b83c5e60a33f2d6", mac="02:11:22:33:44:55")
segments = parse_guid(guid)
check = verify_guid(guid, "4b83c5e60a33f2d6")  # verifies F1 and F4 only
```

MAC input accepts six raw bytes or 12 hex digits, either without separators or
with consistent colons/hyphens. MAC hex case does not matter. The MAC-to-F2
arithmetic is pure Python: no emulator, native library, snapshot or host interface
query is needed. It reproduces the verified x86_64 implementation; other native
library versions and architectures have not been compared.

A fixed MAC produces the same F2 independently of android_id. Select the MAC used
by the native identity explicitly: the native implementation uses an eligible
network interface, whose MAC can change across environments. When migrating an
existing session, preserve its original GUID/F2.

Without `mac`, F2 still defaults to `00000000000000`. An explicit `f2=` / `--f2`
overrides it, and cannot be combined with `mac=` / `--mac`. The historical sample
`97cccc9966e22c` remains available as `OBSERVED_F2`; it is not a universal constant.
F3 defaults to zeros and can be set with `conf2=` / `--conf2`. Both explicit
segments accept 14 printable ASCII characters other than `.`.

android_id is used verbatim, so its hex case matters. `verify_guid` continues to
verify F1 and F4; it does not check the supplied MAC or F2.

## Determinism

A fixed `seed` reproduces every field the seed controls - `dataIV`, the movieId,
R2, SessionKeyR1, the ExtDeviceAuthBlock, the padding layout and the full payload
- byte for byte. The 256-byte RSA-OAEP `wrappedKey` is the one exception: OAEP
draws a fresh random salt, so two runs differ in those 256 bytes while the
payload stays identical. This is expected, not a bug.

## Verification status

What the test suite and checks establish:

- **Container round-trip.** Build then parse returns the exact payload; a single
  flipped bit in `wrappedKey` is rejected by OAEP; size conservation holds
  (`total = 304 + payloadLen`, `payloadLen % 16 == 0`).
- **D(R2).** The pure-Python D function matches recovered `(R2, DASk)` pairs; a
  representative set is embedded in `tests/test_session_key.py`. The pure-Python
  AES-128 block cipher is checked against the FIPS-197 test vector.
- **Reference equivalence.** With the same certificate, keyUri, adamId,
  timestamp and seed, this package and the original generator produce identical
  `dataIV`, `certHash`, `payload` and TLLV stream.
- **Field layer.** The ExtDeviceAuthBlock encrypt/decrypt round-trips and fails on
  a mismatched certificate; OfflineSync is `version=0` plus 36 bytes; the padding
  samplers satisfy their alignment invariants.
- **GUID.** All 7 recovered (android_id, F1) pairs reproduce byte for byte; the
  upstream work additionally recorded 100/100 random android_ids against the
  emulated routine and 18/18 captured cold-start samples.

Live acceptance:

- **A generated message was accepted by a real device.** The SPC built for
  adamId 6833400794 was submitted from a real device and verified successfully
  (operator report, 2026-12-01). This closes the server-acceptance question for
  that parameter set.

What remains open:

- Acceptance for other inputs - different certificates, keyUri shapes or client
  builds - is still unverified.

Run the suite yourself:

```
python -m unittest discover -s tests -v
```

## Layout

```
kotone/
  kotone/
    container.py     SPC v2 header + AES-128-CBC payload
    tllv.py          plaintext TLLV stream
    session_key.py   D(R2), SessionKeyR1, pure-Python AES fallback
    fields.py        ExtDeviceAuthBlock, OfflineSync, padding layout
    movieid.py       KDGenMovieId PRNG
    guid.py          GUID assembly and parsing
    _guid_f1.py      generated F1 = G(android_id) digest
    generator.py     SpcRequest / generate / inspect_spc
    cli.py           command line entry point
  tests/             unittest regression suite
  docs/FORMAT.md     binary format reference
  examples/          runnable example
  pyproject.toml
  LICENSE
  CHANGELOG.md
```

## Responsible use

The toolkit only operates on data you provide (a certificate bundle and your own
inputs). Whether you are allowed to submit SPC messages, and to which service,
is governed by the law where you are and by the terms that apply to that service
- that part is on you.

## License

MIT - see [LICENSE](LICENSE).
