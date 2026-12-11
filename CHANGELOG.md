# Changelog

## 0.1 — 2026-12-11

Initial release.

- Audit npm and PyPI packages against the registry, OSV.dev, npm/pypistats downloads and GitHub.
- `SAFE` / `CAUTION` / `BLOCK` verdict with a 0–100 score, per-signal `reasons[]` and a recommended action (including the minimal published upgrade that clears every advisory).
- Slopsquatting detection: missing package, freshly published package, near-zero adoption, look-alike names.
- License classification into `permissive` / `copyleft_weak` / `copyleft_strong` / `unknown`, SPDX-normalized, with dual-license handling.
- Version and range resolution (PEP 440 specifiers, npm `^ ~ x >= < || -` ranges).
- Graceful degradation for every optional source; `UNKNOWN` verdict and no billing when the registry cannot be read.
- Pay per event `package-audited`, charged once per completed registry lookup, streamed per package as results are stored.
- `fail_on_verdict` CI gate that fails the run after writing the dataset.
- Apify dataset schema with two views, `SUMMARY` key-value record, MCP usage examples.
