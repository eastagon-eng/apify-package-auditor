# Package Security & License Auditor (8 ecosystems · manifests · OSV · slopsquatting)

**Ask before you `install`.** This Actor audits the dependencies an AI coding agent is about to install — a package list or a whole manifest — and answers four questions in one call:

1. **Does the package exist?** — a hallucinated or mistyped name is the classic entry point for a supply-chain attack.
2. **Is this exact version vulnerable?** — every advisory for that version from Google's [OSV.dev](https://osv.dev) database (GHSA, CVE, PYSEC, RUSTSEC, GO, …), deduplicated across aliases.
3. **Can I ship it commercially?** — SPDX-normalized license with a permissive / weak-copyleft / strong-copyleft verdict.
4. **Is it maintained and real?** — release cadence, deprecation, yanking, archived repo, weekly downloads, GitHub stars.

Each package comes back as **`SAFE` / `CAUTION` / `BLOCK`** with a 0–100 score, machine-readable reasons, and a recommended action (usually "upgrade to X, which clears all advisories"). Built to be called from Claude Code, Cursor, Codex, or any agent through the Apify MCP server.

**8 ecosystems:** PyPI · npm · crates.io · Go modules · Maven Central · RubyGems · Packagist · NuGet
**9 manifest formats:** `package.json` · `package-lock.json` · `requirements.txt` · `pyproject.toml` · `Cargo.toml` · `go.mod` · `pom.xml` · `Gemfile` · `composer.json`

---

## Why this exists

LLMs invent package names. A USENIX Security 2025 study of 16 code-generating models produced **440,445 hallucinated package recommendations (19.7%) out of 2.23 million**, including **205,474 unique non-existent package names** — 21.7% for open-source models and 5.2% for commercial ones ([Spracklen et al., *We Have a Package for You!*](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)). Once an agent types `pip install <invented-name>` — or `npm install`, `cargo add`, `go get` — anyone who registers that name owns the install. That attack has a name now: **slopsquatting**.

An agent cannot fix this by "being careful" — it has no registry, no advisory feed and no license database in its context. This Actor gives it one, for a cent per package.

Point it at a repository's `package-lock.json` or `go.mod` and it audits the *whole* dependency tree in one run, with `found_in` / `dependency_scope` telling you which file and which scope (runtime, dev, optional, build, indirect) every package came from.

## What it checks

| Source | Used for | Auth |
| --- | --- | --- |
| `pypi.org/pypi/{name}/json` | versions, release dates, license, classifiers, deprecation, yanked files, project URLs | none |
| `registry.npmjs.org/{name}` | dist-tags, `time`, per-version license and deprecation, repository | none |
| `crates.io/api/v1/crates/{name}` (+ `/{version}`) | versions, per-version license, yanked flags, 90-day and all-time downloads, repository | none |
| `proxy.golang.org/{module}/@v/list`, `/@latest`, `/@v/{version}.info` | module versions, latest tag, release times | none |
| `repo1.maven.org/.../maven-metadata.xml` + `solrsearch/select` | versions, latest/release, version count, last publish | none |
| POM (`{group}/{artifact}/{version}/{artifact}-{version}.pom`, parents up to 3 hops) | licenses, SCM/repository URL, description | none |
| `rubygems.org/api/v1/gems/{name}.json`, `/versions/{name}.json` | latest version, all versions with release dates, licenses, downloads, source URI | none |
| `repo.packagist.org/p2/{vendor}/{package}.json`, `packagist.org/packages/...` | versions (minified p2), release times, license, abandoned flag, monthly/total downloads, GitHub stars | none |
| `azuresearch-usnc.nuget.org/query` + `registration5-semver1/{id}/index.json` + `flatcontainer/...index.json` + `...nuspec` | versions, publish dates, deprecation, license expression, repository, total downloads | none |
| `api.osv.dev/v1/query` | vulnerabilities for the resolved version, in all 8 ecosystems | none |
| `api.npmjs.org/downloads/point/last-week/{name}` | npm weekly downloads | none |
| `pypistats.org/api/packages/{name}/recent` | PyPI weekly downloads (best effort, rate-limited) | none |
| `api.github.com/repos/{owner}/{repo}` | stars, archived, last push, license | optional token |
| `api.deps.dev/v3/systems/go/packages/{module}` | Go module license when GitHub is unavailable | none |

All are free, official APIs. Requests are parallel (`httpx`), retried with exponential backoff + jitter, honour `Retry-After`, and degrade gracefully: a GitHub rate limit becomes `"github_status": "rate_limited"`, a pypistats timeout becomes `"weekly_downloads": null` — neither changes a verdict by itself, and neither is ever silently treated as zero adoption. crates.io requests are throttled to **one per second**, as their API policy asks.

## Verdicts and score

| Verdict | Score | Meaning for an agent |
| --- | --- | --- |
| `SAFE` | 78–100 | No blocking signal. Install. |
| `CAUTION` | 45–77 | Install only with review: strong copyleft, deprecated, stale, medium advisories, look-alike name, or an unavailable vulnerability feed. |
| `BLOCK` | 0–44 | Do not install: package missing, version missing, critical/high CVEs, brand-new with no adoption, yanked release. |
| `UNKNOWN` | `null` | The lookup could not complete (timeout, rate limit, network). **Not billed** — retry. |

Hard rules that no amount of good signals can outvote:

- critical advisory → `BLOCK`
- package or requested version not in the registry → `BLOCK` (score 0 / 5)
- strong copyleft (AGPL, GPL, SSPL, EUPL) → never `SAFE`
- first published < 14 days ago, or < 100 weekly downloads on a young package → `BLOCK`
- deprecated or archived → never `SAFE`
- if OSV could not be reached, the score is capped at 74 (`CAUTION`): an unverified package is not a safe package

Score deductions are listed per package in `reasons[]` with a `code`, a human `message` and the exact `impact`, so an agent can explain *why* it refused.

### License categories

| Category | Examples | Risk |
| --- | --- | --- |
| `permissive` | MIT, Apache-2.0, BSD-2/3-Clause, ISC, 0BSD, Unlicense, CC0, Zlib, PSF-2.0 | low |
| `copyleft_weak` | LGPL-2.1/3.0, MPL-2.0, EPL-2.0, CDDL, CPL, Artistic-2.0 | medium |
| `copyleft_strong` | AGPL-3.0, GPL-2.0/3.0, SSPL-1.0, EUPL-1.2 | high |
| `unknown` | missing, `UNKNOWN`, proprietary, non-commercial | unknown |

License strings are normalized through SPDX (`packaging.licenses`); PyPI classifiers, human license names, crate `MIT OR Apache-2.0` expressions, RubyGems license arrays, Composer license arrays, NuGet license expressions and dual licenses (`MIT OR GPL-3.0` = permissive option available, `MIT AND GPL-3.0` = GPL obligations) are handled. Maven licenses come from the POM, following `<parent>` up to three hops (log4j-core 2.14.1 declares none itself — the Apache license lives three POMs up). Go modules carry no license at all in the module proxy, so the GitHub repository's SPDX id is used, with deps.dev as the fallback when GitHub is rate-limited.

### Slopsquatting detection

`slopsquatting_risk` starts from the registry's own history:

- not found in the registry → **high**
- first published within 14 days → **high** (within 90 days → medium)
- fewer than 100 weekly downloads on a package younger than a year → **high**
- name one or two edits away from a popular package (`reqeusts` vs `requests`, `org.apache.logging.log4j:log4j-cor` vs `log4j-core`) → medium, with the look-alike named
- no public source repository, deprecation notice → recorded as signals

Every signal is returned in `slopsquatting_signals[]` in plain language, so the agent can quote the evidence instead of an unexplained number.

## Quick start

### 1. Apify Console

Open the Actor, paste packages into **Packages to audit** — or paste a whole dependency file into **Manifest text** — and press **Start**. Results land in the **Audit verdicts** view of the Output tab.

### 2. Apify API

```bash
curl -X POST "https://api.apify.com/v2/acts/roselike_nicotiana~apify-package-auditor/runs?token=$APIFY_TOKEN&waitForFinish=120" \
  -H "Content-Type: application/json" \
  -d '{
        "manifest_url": "https://github.com/psf/requests/blob/main/pyproject.toml",
        "packages": ["maven:org.apache.logging.log4j:log4j-core@2.14.1", "nuget:Newtonsoft.Json@13.0.3"],
        "fail_on_verdict": "block"
      }'

# then read the run's default dataset
curl "https://api.apify.com/v2/datasets/<DEFAULT_DATASET_ID>/items?token=$APIFY_TOKEN&format=json"
```

### 3. MCP (Claude Code, Cursor, Codex, …)

The Actor is exposed as an MCP tool by the [Apify MCP server](https://docs.apify.com/platform/integrations/mcp).

**Remote (recommended, OAuth on first connect)**

Claude Code — `.mcp.json` in the repository root:

```json
{
  "mcpServers": {
    "apify": {
      "type": "http",
      "url": "https://mcp.apify.com?tools=roselike_nicotiana/apify-package-auditor"
    }
  }
}
```

Cursor — `~/.cursor/mcp.json` (or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?tools=roselike_nicotiana/apify-package-auditor"
    }
  }
}
```

Codex — `~/.codex/config.toml`:

```toml
[mcp_servers.apify]
url = "https://mcp.apify.com?tools=roselike_nicotiana/apify-package-auditor"
```

Or sign in with a token instead of OAuth by adding `"headers": {"Authorization": "Bearer <APIFY_TOKEN>"}` to the server entry.

**Local stdio** (clients without remote MCP support):

```json
{
  "mcpServers": {
    "apify": {
      "command": "npx",
      "args": ["-y", "@apify/actors-mcp-server", "--tools", "roselike_nicotiana/apify-package-auditor"],
      "env": { "APIFY_TOKEN": "<APIFY_TOKEN>" }
    }
  }
}
```

**Agent instruction** that turns it into a guard rail:

> Before adding any dependency — `npm install`, `pip install`, `cargo add`, `go get`, a Maven/Gradle/NuGet reference or a Composer requirement — call the package auditor with the package and version, or with the manifest you are about to write. Do not install anything with verdict `BLOCK`. For `CAUTION`, show me the reasons (license, advisories) and wait for my confirmation. If a package is `UNKNOWN`, retry once and then ask me.

## Input

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `packages` | array of strings (0–200) | — | `pypi:name`, `npm:name@1.2.3`, `cargo:serde`, `go:github.com/gin-gonic/gin@v1.9.1`, `maven:group:artifact@1.2.3`, `rubygems:rails`, `packagist:vendor/package@6.4.0`, `nuget:Name@1.2.3`. A bare name uses `default_ecosystem`. Optional when a manifest is supplied. |
| `manifest_text` | string | — | A dependency file pasted as text (up to 4 MB). Format auto-detected. |
| `manifest_url` | string | — | Public URL of a dependency file. GitHub/GitLab `blob` links are rewritten to raw URLs. |
| `manifest_format` | enum | `auto` | Force a format when detection is ambiguous. |
| `include_dev_dependencies` | boolean | `true` | Also audit dev/test dependency groups (manifests only). |
| `default_ecosystem` | `pypi` \| `npm` \| `cargo` \| `go` \| `maven` \| `rubygems` \| `packagist` \| `nuget` | `pypi` | Ecosystem for bare names. |
| `include_download_stats` | boolean | `true` | Fetch weekly downloads for PyPI/npm (one extra request per package). |
| `concurrency` | integer 1–10 | `5` | Packages audited in parallel. |
| `fail_on_verdict` | `none` \| `block` \| `caution` \| `unknown` | `none` | Fail the run (exit code 1) after writing results, for CI gates. |
| `github_token` | secret string | — | Optional read-only token for the GitHub lookup (anonymous quota is 60 req/h). |

### Ecosystems

| Ecosystem | Prefixes | Package spelling | Version handling |
| --- | --- | --- | --- |
| PyPI | `pypi:` `pip:` `python:` | `requests` | PEP 440 specifiers (`==`, `>=`, `~=`, `,`) |
| npm | `npm:` `node:` `js:` | `express`, `@scope/pkg` | npm semver (`^ ~ x`, hyphen, `\|\|`) |
| crates.io | `cargo:` `crates:` `crates.io:` | `serde` | Cargo requirements: a full `1.2.3` is an exact pin, `1.2`/`^1.2` means `^1.2` |
| Go | `go:` `golang:` | `github.com/gin-gonic/gin` | exact tag only (`v1.9.1`); Go has no ranges |
| Maven | `maven:` `mvn:` `java:` | `group:artifact` | exact or bracket ranges (`[2.0,3.0)`, `[1.0,2.0),[3.0]`) |
| RubyGems | `rubygems:` `gem:` `ruby:` | `rails` | `~>`, `>=`, `<`, comparator lists |
| Packagist | `packagist:` `composer:` `php:` | `vendor/package` | Composer constraints (`^`, `~`, `*`, `>=`, `\|\|`) |
| NuGet | `nuget:` `dotnet:` `csharp:` | `Newtonsoft.Json` | exact, `[13.0.3]`, `[1.0,2.0)`, `1.0.*` |

Range selectors are resolved to the newest published release that satisfies them, so the audit covers the version that would actually be installed. A requested version that is not published comes back as `BLOCK` with `version_not_found` — the shape of a hallucinated pin.

### Manifests

| Format | Read from | Notes |
| --- | --- | --- |
| `package.json` | `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies` | `npm:` aliases followed; `git:`/`file:`/`workspace:` entries skipped with a reason |
| `package-lock.json` | `packages` (v2/v3) or nested `dependencies` (v1) | every installed version, including nested duplicates; `dev`/`optional`/`peer` scopes kept |
| `requirements.txt` | one requirement per line | extras, environment markers, `==`/`===`/ranges, PEP 508 URLs; `-r`, `-e`, `--index-url`, `--hash` skipped with a reason |
| `pyproject.toml` | PEP 621 `dependencies` + extras, and Poetry (`[tool.poetry.dependencies]`, dev groups) | Poetry `^`/`~` translated to PEP 440; `python` and path/git entries skipped |
| `Cargo.toml` | `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[target.*.…]` | tables, `package =` renames, `workspace = true`; git/path deps skipped |
| `go.mod` | `require` blocks and single-line requires | `// indirect` marked as scope `indirect`; `replace`/`exclude` ignored |
| `pom.xml` | `<project><dependencies>` | `${property}` substitution, `<scope>test` → dev, `dependencyManagement`/BOM imports skipped |
| `Gemfile` | `gem "..."` lines | `group :development, :test do … end` and `group:` options → dev; `git:`/`path:` skipped |
| `composer.json` | `require`, `require-dev` | `php`, `ext-*`, `lib-*` and `dev-*` branch constraints skipped with a reason |

When both `packages` and a manifest are given they are merged and de-duplicated by ecosystem + name + version selector (first occurrence wins), and the total is capped at 200 packages. Every dataset item says where it came from (`found_in`) and its manifest scope (`dependency_scope`). Skipped entries and their reasons are listed in the run's `manifests[].skipped[]` summary, so nothing disappears silently.

`manifest_url` accepts public HTTP(S) URLs only. GitHub/GitLab `blob` pages are converted to raw files; loopback, private, link-local and cloud-metadata addresses are refused.

## Output

One dataset item per package. Key fields:

| Field | Description |
| --- | --- |
| `verdict`, `score` | `SAFE` / `CAUTION` / `BLOCK` / `UNKNOWN`, 0–100 (or `null`). |
| `verdict_summary` | One sentence for an LLM: verdict, package, license, advisory count, top reason. |
| `recommended_action` | Install / review / upgrade to `X` / refuse, with the reason. |
| `version_requested`, `version_resolved`, `version_latest` | What was asked for, what was audited, what is current. |
| `license`, `license_spdx`, `license_category`, `license_risk`, `license_note` | License analysis. |
| `vulnerabilities[]` | `id`, `aliases`, `severity`, `cvss_score`, `summary`, `fixed_versions`, `url` (OSV record). |
| `vulnerability_summary` | Counts per severity + `fix_available` + `recommended_fix_version` (validated to exist in the registry, and the highest per-advisory fix when one issue has several source records). |
| `slopsquatting_risk`, `slopsquatting_signals[]` | Hallucinated/cloned-name risk with evidence. |
| `maintenance` | Package age, last release, deprecation, yanked, archived, release count. |
| `adoption` | `weekly_downloads` (+ `downloads_source`), `total_downloads`, GitHub stars/forks. |
| `found_in`, `dependency_scope` | `packages` or `manifest_text`/`manifest_url:<url>`; runtime/dev/optional/peer/build/indirect. |
| `reasons[]` | Every scoring signal with `code`, `message`, `impact`. |
| `sources[]` | Per-source status, HTTP code, latency and error detail — full provenance, including `pom`, `pom_parent`, `nuspec`, `version_info`, `registry_version` lookups. |
| `charged` | Whether this item consumed one `package-audited` event. |

Real output for `pypi:requests` (trimmed):

```json
{
  "ecosystem": "pypi",
  "name": "requests",
  "version_resolved": "2.34.2",
  "version_latest": "2.34.2",
  "verdict": "SAFE",
  "score": 100,
  "verdict_summary": "SAFE 100/100 — pypi:requests@2.34.2 (Apache-2.0 license)",
  "recommended_action": "Safe to install requests@2.34.2 (score 100/100, no blocking signal).",
  "license": "Apache-2.0",
  "license_category": "permissive",
  "vulnerability_summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0,
                            "highest_severity": null, "fix_available": false,
                            "recommended_fix_version": null},
  "slopsquatting_risk": "low",
  "adoption": {"weekly_downloads": 355939225, "downloads_source": "pypistats last-week",
               "total_downloads": null, "github_stars": 54895, "github_forks": 10864},
  "found_in": null,
  "dependency_scope": null,
  "charged": true,
  "reasons": []
}
```

A vulnerable Maven artifact, `maven:org.apache.logging.log4j:log4j-core@2.14.1` (trimmed):

```json
{
  "ecosystem": "maven",
  "name": "org.apache.logging.log4j:log4j-core",
  "version_resolved": "2.14.1",
  "verdict": "BLOCK",
  "score": 20,
  "verdict_summary": "BLOCK 20/100 — maven:org.apache.logging.log4j:log4j-core@2.14.1 (Apache-2.0 license), 8 advisory(ies), highest critical.",
  "recommended_action": "Do not install org.apache.logging.log4j:log4j-core@2.14.1: it has 8 critical advisory(ies). Upgrade to 2.25.4.",
  "license_spdx": "Apache-2.0",
  "license_category": "permissive",
  "vulnerability_summary": {"total": 8, "critical": 8, "high": 0, "medium": 0, "low": 0,
                            "highest_severity": "critical", "fix_available": true,
                            "recommended_fix_version": "2.25.4"},
  "sources": [
    {"name": "registry", "status": "ok", "http_status": 200},
    {"name": "pom", "status": "ok", "http_status": 200},
    {"name": "pom_parent", "status": "ok", "http_status": 200},
    {"name": "osv", "status": "ok", "http_status": 200}
  ]
}
```

A missing package returns `BLOCK`, score `0`, `slopsquatting_risk: "high"`, reason `package_not_found`, and a `registry_url` to verify the spelling — in every ecosystem.

The run also writes a **`SUMMARY`** record to the key-value store (counts, per-ecosystem counts, manifest results with skipped entries, blocked/caution package lists, invalid entries, billing, gate result, `budget_stopped`). Results are pushed and billed **per package as each audit finishes**, so an aborted or budget-limited run keeps everything it already produced.

## Billing

Pay per event: **one `package-audited` event per package whose registry lookup completed**, including `BLOCK` verdicts and packages that do not exist (the answer is the product).

Never charged: invalid input entries, manifest entries that could not be parsed, registry timeouts, network errors, rate limits — those come back as `UNKNOWN` with `"charged": false`. The manifest fetch itself is free.

The Apify platform may additionally charge the synthetic `apify-actor-start` and `apify-default-dataset-item` events; adjust or remove them in the Console monetization tab if you prefer.

## Use it as a CI gate

Set `fail_on_verdict: "block"` (or `"caution"`) and point `manifest_url` at the lockfile in the repository. In a pipeline, a non-zero Actor exit status stops the step while the full report is still in the dataset — so the failing build tells you exactly which package blocked it.

## Limitations

- Public data only: no private registries, no SCA tool with commercial advisory feeds, no malware sandbox. `SAFE` means "no public signal is against it", not "audited source code".
- GitHub lookups use the anonymous 60 requests/hour quota unless `github_token` is set; if a supplied token is rejected, the Actor retries anonymously instead of dropping the repository signals. The verdict is unaffected either way — `github_status` shows `rate_limited`, `unauthorized` or `error`.
- `pypistats.org` rate-limits by IP (about 100 requests/hour). In large batches PyPI download counts may be `null`; scoring then skips adoption penalties rather than assuming zero.
- Download signals differ by registry: npm and PyPI publish weekly counts; crates.io a 90-day count and Packagist a monthly count (both converted to a weekly estimate, and labelled as such); RubyGems, NuGet, Maven and Go publish no time-windowed counts, so only `total_downloads` is filled and the low-adoption rules rely on package age.
- Go modules have no license in the module proxy; the GitHub repository's license is used, and when GitHub is rate-limited the license comes from deps.dev. Modules hosted nowhere public (e.g. `example.com/internal`) come back with an `unknown` license.
- Maven has no package age or download stats: `maven-metadata.xml` gives versions and last publish only, so slopsquatting detection for Maven relies on the registry response (missing artifact) and name look-alikes.
- NuGet `@v/list`-style yanking does not exist; a version that is unlisted but still served by the flat container is audited normally.
- The typosquat comparison uses a curated list of 40-50 popular packages per ecosystem, not the whole registry.
- Version-range resolution covers everyday selectors (`^`, `~`, `~>`, `x`, `>=`, `<`, `||`, hyphen ranges, PEP 440 specifiers, Maven/NuGet bracket ranges) but not every exotic form. `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `packages.lock.json` and `pnpm-lock.yaml` are not read yet — the manifest they lock (`Cargo.toml`, `Gemfile`, `composer.json`, `package.json`) is.
- Manifests are capped at 4 MB and 200 audited packages per run.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q            # 222 offline tests over recorded fixtures
.venv/bin/python scripts/record_fixtures.py    # refresh fixtures from the live APIs
RUN_NETWORK_TESTS=1 .venv/bin/python -m pytest tests -q   # 242 tests: + 20 live API and Actor runs
.venv/bin/python scripts/verify_live.py --with-sample-manifest --json verification/live-audit.json
```

Local pay-per-event run (no Apify account needed):

```bash
mkdir -p .local-run/storage/key_value_stores/default
cat > .local-run/storage/key_value_stores/default/INPUT.json <<'JSON'
{
  "packages": ["pypi:requests", "cargo:serde", "go:github.com/gin-gonic/gin@v1.9.1"],
  "manifest_text": "{\"dependencies\": {\"express\": \"^5.0.0\"}}",
  "fail_on_verdict": "none"
}
JSON
ACTOR_TEST_PAY_PER_EVENT=true APIFY_LOCAL_STORAGE_DIR=.local-run/storage python -m src
# results: .local-run/storage/datasets/default/*.json
# billing: .local-run/storage/datasets/charging-log/*.json
```

## Version

`0.2` — 8 ecosystems, 9 manifest formats, 200 packages per run. Requested versions, OSV data and download counts are captured at run time; re-run an audit instead of trusting a cached verdict.
