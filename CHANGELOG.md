# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-01

### Added
- Initial standalone release, extracted from the original research scripts and
  reorganised into an installable package (`kotone`).
- `kotone.container`: SPC v2 container builder and parser (304-byte header,
  RSA-2048-OAEP-SHA256 wrapped key, AES-128-CBC payload).
- `kotone.tllv`: plaintext TLLV stream serializer/parser with the 19 semantic
  tags and padding/decoy layout.
- `kotone.session_key`: pure-Python D-function (`DASk = D(R2)`) and the
  SessionKeyR1 / SessionKeyR1Integrity builder, with no native dependency.
- `kotone.fields`: closed ExtDeviceAuthBlock body, OfflineSync value and the
  padding/decoy sampling formulas.
- `kotone.movieid`: KDGenMovieId MT19937-based PRNG.
- `kotone.generator`: high-level `SpcRequest` / `generate` / `inspect_spc`
  orchestration with three self-checks (container round-trip, R1 integrity,
  ExtDeviceAuthBlock decrypt).
- `kotone` command line interface: `generate`, `inspect`, `guid`,
  `parse-guid` and `selftest`.
- `kotone.guid` / `kotone._guid_f1`: pure-Python GUID generation - `build_guid`,
  `parse_guid`, `verify_guid` and the F1 = G(android_id) digest.
- A `unittest` regression suite (44 tests) covering every layer.

### Changed

- GUID: F2 now defaults to `00000000000000`; the observed value `97cccc9966e22c`
  is kept as `OBSERVED_F2` and can be passed through `f2=` / `--f2`.
- GUID: F2 and F3 now accept any 14 printable ASCII characters except `.`, matching
  the service, which validates only the segment length.
- Layout: the package directory moved from `src/kotone/` to `kotone/` at the
  project root; `PYTHONPATH=src` is no longer needed and `python -m kotone`
  works from the project root.

### Notes
- Deterministic builds: a fixed `--seed` reproduces every seed-controlled field
  byte for byte. The 256-byte `wrappedKey` still differs between runs because
  RSA-OAEP uses a fresh random salt by design.
- Behaviour is byte-equivalent to the original reference generator for the same
  inputs; see `README.md` for the verification summary.
- Live check: a generated SPC (adamId 6833400794) was accepted and verified on a
  real device (2026-12-01).
- GUID F2: the service does not validate F2 content beyond its 14-character
  length; arbitrary 14-character values are accepted (operator test).
