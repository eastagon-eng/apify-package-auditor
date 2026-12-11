# Changelog

## 0.2 — 2026-12-11

Eight ecosystems, nine manifest formats, 200 packages per run.

### Added
- **Four more registries: crates.io (Rust), Go modules, Maven Central (Java/Kotlin), RubyGems, Packagist (PHP) and NuGet (.NET)** — six new, eight in total with PyPI and npm. Prefixes `cargo:`/`crates:`/`crates.io:`, `go:`/`golang:`, `maven:`/`mvn:`/`java:`, `rubygems:`/`gem:`/`ruby:`, `packagist:`/`composer:`/`php:`, `nuget:`/`dotnet:`/`csharp:`. All free, public, no-auth official APIs; crates.io is throttled to one request per second per their policy and Go module paths are `!`-escaped per the proxy spec.
- **Manifest input**: `manifest_text` (pasted file) and `manifest_url` (public URL, GitHub/GitLab `blob` pages rewritten to raw), with `manifest_format` detection and `include_dev_dependencies`. Supported formats: `package.json`, `package-lock.json` (v1/v2/v3), `requirements.txt`, `pyproject.toml` (PEP 621 + Poetry), `Cargo.toml`, `go.mod`, `pom.xml`, `Gemfile`, `composer.json`. `packages` is now optional and merges with any manifest, de-duplicated by ecosystem + name + version.
- Per-package provenance: `found_in` and `dependency_scope` (runtime/dev/optional/peer/build/indirect); manifest summary with every skipped entry and its reason.
- Maven POM parent traversal (up to 3 hops) for licenses and repository URL; NuGet `registration5-semver1` + `.nuspec` for publish dates, deprecation, license expression and repository; RubyGems version history; Packagist minified p2 parsing plus monthly/all-time downloads.
- `adoption.total_downloads` for registries that publish all-time counts.
- SSRF guard for `manifest_url`: loopback, private, link-local and cloud-metadata addresses are refused; documents are capped at 4 MB.
- Typosquat lists extended to top crates, Go modules, Maven artifacts, gems, Composer packages and NuGet packages (case-insensitive matching).

### Changed
- Maximum packages per run raised from 50 to **200**.
- `recommended_fix_version` now takes the highest per-source fix when one advisory is described by several OSV records (GHSA + RUSTSEC), instead of the lowest of the union — the lower fix could still be affected by the other record.
- OSV queries map each ecosystem to its OSV spelling (`crates.io`, `Go`, `Maven`, `RubyGems`, `Packagist`, `NuGet`) and normalize names accordingly; Go versions are sent without the `v` prefix.
- Cargo requirements follow Cargo semantics: a full `1.2.3` is an exact pin, `1.2` is `^1.2`.
- Version resolution dispatches per ecosystem: PEP 440 (PyPI), npm semver (npm/cargo), exact tags (Go), loose comparator/range engine (Maven, RubyGems, Packagist, NuGet) supporting `~>`, `^`, `~`, `*`, bracket ranges and comparator lists.
- `default_ecosystem` and `manifest_format` accept the new ecosystems and formats; input/output/dataset schemas updated.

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
