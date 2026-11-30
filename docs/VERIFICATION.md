# Verification record

This file records what was actually run against this code, so the claims in the
README can be checked and reproduced.

## Unit and integration suite

```
python -m unittest discover -s tests -v
```

Result: 44 tests, all passing. Coverage:

- `tllv`: stream round-trip, 19 semantic tags in order, block-arithmetic
  invariants, fixed-RNG determinism, segment-1-only mode, MediaPlaybackState
  field decode.
- `container`: RSA-2048 leaf selection from a mixed bundle, build/parse
  round-trip, OAEP rejection of a one-bit tamper, size conservation, rejection of
  an unaligned payload.
- `session_key`: D(R2) against recovered vectors, stage composition, FIPS-197
  AES test vector for the pure-Python block cipher, HU derivation, SessionKeyR1
  build/verify round-trip and tamper detection.
- `fields`: ExtDeviceAuthBlock encrypt/decrypt round-trip and wrong-certificate
  rejection, OfflineSync shape, padding/decoy sampling invariants, full layout
  tag coverage.
- `generator`: seed-level determinism of payload/IV/movieId, size and block
  summary, inspect round-trip, distinct seeds, empty keyUri rejection, explicit
  session-key injection.
- `cli`: real `python -m kotone generate` / `inspect` in a subprocess, plus
- `cli`: real `python -m kotone generate` / `inspect` / `guid` in a
  subprocess, plus `selftest`.
- `guid`: F1 against the 7 recovered (android_id, F1) pairs, full 111-character
  GUID assembly, segment structure, F2/F3 overrides, parse/verify round-trip and
  input validation.

## Self-test

```
python -m kotone selftest
```

Result: PASS. The selftest generates a throwaway RSA-2048 certificate, builds a
message, decrypts it back with the private key and confirms container validity,
payload decryption, seed determinism, OAEP-salt randomization, size conservation
and the 19-block semantic count.

## Byte-equivalence with the reference generator

The package was compared against the original reference generator on a supplied
FPS certificate bundle, with identical `keyUri`, `adamId`, timestamp and seed:

- Header version/reserved/dataIV: identical.
- certHash + payloadLength + payload: identical.
- Every TLLV block count and the movieId / R2 / DASk / R1-integrity values:
  identical.
- wrappedKey (bytes 0x18..0x118): differs, as expected, because RSA-OAEP uses a
  fresh random salt on each call.

## GUID generation

```
python -m unittest discover -s tests -p "test_guid.py" -v
kotone guid 4b83c5e60a33f2d6
```

- All 7 recovered (android_id, F1) pairs reproduce byte for byte
  (`tests/test_guid.py`).
- The 111-character GUID for `4b83c5e60a33f2d6` has the expected F4 SHA-1 tail
  and segment lengths, and its F2 equals `DEFAULT_F2` (`00000000000000`).
  Passing `f2=OBSERVED_F2` (`97cccc9966e22c`) reproduces the recorded on-device
  sample exactly.
- Recorded upstream, not re-run here: 100/100 random android_ids were byte
  identical to the emulated routine over the full 20-byte digest, and 18/18
  fresh cold-start captures matched.

## Packaging

```
python -m build
```

Produces `kotone-0.1.0.tar.gz` and `kotone-0.1.0-py3-none-any.whl`. The wheel was
installed into a fresh virtual environment; `kotone --version` and
`kotone selftest` both ran from the installed console script.

## Live acceptance

- The SPC generated for adamId 6833400794 (7296 bytes, certificate bundle used in
  the equivalence test, keyUri ending /p1548022657/c6, config 4b83c5e60a33f2d6)
  was submitted from a real device and verified successfully (operator report,
  2026-12-01).

## Not verified

- Acceptance for other certificates, keyUri shapes or client builds.
- Behaviour on inputs other than those used here.
