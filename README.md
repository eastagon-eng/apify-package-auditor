# Package Security & License Auditor (npm · PyPI · OSV · slopsquatting)

**Ask before you `install`.** This Actor audits the packages an AI coding agent is about to install and answers four questions in one call:

1. **Does the package exist?** — a hallucinated or mistyped name is the classic entry point for a supply-chain attack.
2. **Is this exact version vulnerable?** — every advisory for that version from Google's [OSV.dev](https://osv.dev) database (GHSA, CVE, PYSEC, npm advisories), deduplicated across aliases.
3. **Can I ship it commercially?** — SPDX-normalized license with a permissive / weak-copyleft / strong-copyleft verdict.
4. **Is it maintained and real?** — release cadence, deprecation, yanking, archived repo, weekly downloads, GitHub stars.

Each package comes back as **`SAFE` / `CAUTION` / `BLOCK`** with a 0–100 score, machine-readable reasons, and a recommended action (usually "upgrade to X, which clears all advisories"). Built to be called from Claude Code, Cursor, Codex, or any agent through the Apify MCP server.

---

## Why this exists

LLMs invent package names. A USENIX Security 2025 study of 16 code-generating models produced **440,445 hallucinated package recommendations (19.7%) out of 2.23 million**, including **205,474 unique non-existent package names** — 21.7% for open-source models and 5.2% for commercial ones ([Spracklen et al., *We Have a Package for You!*](https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen)). Once an agent types `pip install <invented-name>`, anyone who registers that name owns the install. That attack has a name now: **slopsquatting**.

An agent cannot fix this by "being careful" — it has no registry, no advisory feed and no license database in its context. This Actor gives it one, for a cent per package.

## What it checks

| Source | Used for | Auth |
| --- | --- | --- |
| `pypi.org/pypi/{name}/json` | versions, release dates, license, classifiers, deprecation, yanked files, project URLs | none |
| `registry.npmjs.org/{name}` | dist-tags, `time`, per-version license and deprecation, repository | none |
| `api.osv.dev/v1/query` | vulnerabilities for the resolved version (PyPI and npm) | none |
| `api.npmjs.org/downloads/point/last-week/{name}` | npm weekly downloads | none |
| `pypistats.org/api/packages/{name}/recent` | PyPI weekly downloads (best effort, rate-limited) | none |
| `api.github.com/repos/{owner}/{repo}` | stars, archived, last push, license | optional token |

All six are free, official JSON APIs. Requests are parallel (`httpx`), retried with exponential backoff + jitter, honour `Retry-After`, and degrade gracefully: a GitHub rate limit becomes `"github_status": "rate_limited"`, a pypistats timeout becomes `"weekly_downloads": null` — neither changes a verdict by itself, and neither is ever silently treated as zero adoption.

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

License strings are normalized through SPDX (`packaging.licenses`); PyPI classifiers, human license names and dual licenses (`MIT OR GPL-3.0` = permissive option available, `MIT AND GPL-3.0` = GPL obligations) are handled.

### Slopsquatting detection

`slopsquatting_risk` starts from the registry's own history:

- not found in the registry → **high**
- first published within 14 days → **high** (within 90 days → medium)
- fewer than 100 weekly downloads on a package younger than a year → **high**
- name one or two edits away from a popular package (`reqeusts` vs `requests`) → medium, with the look-alike named
- no public source repository, deprecation notice → recorded as signals

Every signal is returned in `slopsquatting_signals[]` in plain language, so the agent can quote the evidence instead of an unexplained number.

## Quick start

### 1. Apify Console

Open the Actor, paste packages into **Packages to audit** and press **Start**. Results land in the **Audit verdicts** view of the Output tab.

### 2. Apify API

```bash
curl -X POST "https://api.apify.com/v2/acts/<USERNAME>~package-security-license-auditor/runs?token=$APIFY_TOKEN&waitForFinish=120" \
  -H "Content-Type: application/json" \
  -d '{"packages":["pypi:requests","pypi:urllib3==1.26.4","npm:express@4.19.2"]}'

# then read the run's default dataset
curl "https://api.apify.com/v2/datasets/<DEFAULT_DATASET_ID>/items?token=$APIFY_TOKEN&format=json"
```

### 3. MCP (Claude Code, Cursor, Codex, …)

The Actor is exposed as an MCP tool by the [Apify MCP server](https://docs.apify.com/platform/integrations/mcp). Replace `<USERNAME>` with your Apify username.

**Remote (recommended, OAuth on first connect)**

Claude Code — `.mcp.json` in the repository root:

```json
{
  "mcpServers": {
    "apify": {
      "type": "http",
      "url": "https://mcp.apify.com?tools=<USERNAME>/package-security-license-auditor"
    }
  }
}
```

Cursor — `~/.cursor/mcp.json` (or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com?tools=<USERNAME>/package-security-license-auditor"
    }
  }
}
```

Codex — `~/.codex/config.toml`:

```toml
[mcp_servers.apify]
url = "https://mcp.apify.com?tools=<USERNAME>/package-security-license-auditor"
```

Or sign in with a token instead of OAuth by adding `"headers": {"Authorization": "Bearer <APIFY_TOKEN>"}` to the server entry.

**Local stdio** (clients without remote MCP support):

```json
{
  "mcpServers": {
    "apify": {
      "command": "npx",
      "args": ["-y", "@apify/actors-mcp-server", "--tools", "<USERNAME>/package-security-license-auditor"],
      "env": { "APIFY_TOKEN": "<APIFY_TOKEN>" }
    }
  }
}
```

**Agent instruction** that turns it into a guard rail:

> Before any `npm install` / `pip install`, call the package auditor with every package and version. Do not install anything with verdict `BLOCK`. For `CAUTION`, show me the reasons (license, advisories) and wait for my confirmation. If a package is `UNKNOWN`, retry once and then ask me.

## Input

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `packages` | array of strings (1–50) | — | `pypi:name`, `pypi:name==1.2.3`, `pypi:urllib3>=1.26,<2`, `npm:name`, `npm:name@1.2.3`, `npm:@scope/name@1.2.3`. A bare name uses `default_ecosystem`. |
| `default_ecosystem` | `pypi` \| `npm` | `pypi` | Ecosystem for bare names. |
| `include_download_stats` | boolean | `true` | Fetch weekly downloads (one extra request per package). |
| `concurrency` | integer 1–10 | `5` | Packages audited in parallel. |
| `fail_on_verdict` | `none` \| `block` \| `caution` \| `unknown` | `none` | Fail the run (exit code 1) after writing results, for CI gates. |
| `github_token` | secret string | — | Optional read-only token for the GitHub lookup (anonymous quota is 60 req/h). |

JSON input (the API and MCP form):

```json
{
  "packages": [
    {"ecosystem": "pypi", "name": "requests"},
    {"ecosystem": "npm", "name": "express", "version": "^4.17.0"}
  ],
  "concurrency": 5,
  "fail_on_verdict": "block"
}
```

Entries are deduplicated, and anything past 50 is dropped with a warning in the run summary. Range selectors are resolved to the newest published release that satisfies them (PEP 440 specifiers for PyPI, npm semver ranges including `^`, `~`, `x`, hyphen ranges and `||`).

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
| `vulnerability_summary` | Counts per severity + `fix_available` + `recommended_fix_version` (validated to exist in the registry). |
| `slopsquatting_risk`, `slopsquatting_signals[]` | Hallucinated/cloned-name risk with evidence. |
| `maintenance` | Package age, last release, deprecation, yanked, archived, release count. |
| `adoption` | Weekly downloads (+ source), GitHub stars/forks. |
| `reasons[]` | Every scoring signal with `code`, `message`, `impact`. |
| `sources[]` | Per-source status, HTTP code, latency and error detail — full provenance. |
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
               "github_stars": 54895, "github_forks": 10864},
  "charged": true,
  "reasons": []
}
```

And a vulnerable pin, `pypi:urllib3==1.26.4` (trimmed):

```json
{
  "ecosystem": "pypi",
  "name": "urllib3",
  "version_resolved": "1.26.4",
  "version_latest": "2.8.0",
  "verdict": "BLOCK",
  "score": 33,
  "verdict_summary": "BLOCK 33/100 — pypi:urllib3@1.26.4 (MIT license), 11 advisory(ies), highest high.",
  "recommended_action": "Do not install urllib3@1.26.4: 11 advisory(ies) affect it. Upgrade to 2.8.0, which clears every one of them.",
  "license_category": "permissive",
  "vulnerability_summary": {"total": 11, "critical": 0, "high": 8, "medium": 3, "low": 0,
                            "highest_severity": "high", "fix_available": true,
                            "recommended_fix_version": "2.8.0"},
  "reasons": [
    {"code": "known_vulnerabilities", "message": "11 known advisory(ies) affect this version (highest severity: high)", "impact": -55},
    {"code": "inactive_package", "message": "no release in 5 years", "impact": -12},
    {"code": "outdated_version", "message": "1.26.4 is not the latest release (2.8.0)", "impact": 0}
  ],
  "charged": true
}
```

A missing package returns `BLOCK`, score `0`, `slopsquatting_risk: "high"`, reason `package_not_found`, and a `registry_url` to verify the spelling.

The run also writes a **`SUMMARY`** record to the key-value store (counts, blocked/caution package lists, invalid entries, billing, gate result, `budget_stopped`) — handy for a CI job that only needs the headline. Results are pushed and billed **per package as each audit finishes**, so an aborted or budget-limited run keeps everything it already produced.

## Billing

Pay per event: **one `package-audited` event per package whose registry lookup completed**, including `BLOCK` verdicts and packages that do not exist (the answer is the product).

Never charged: invalid input entries, registry timeouts, network errors, rate limits — those come back as `UNKNOWN` with `"charged": false`.

The Apify platform may additionally charge the synthetic `apify-actor-start` and `apify-default-dataset-item` events; adjust or remove them in the Console monetization tab if you prefer.

## Use it as a CI gate

Set `fail_on_verdict: "block"` (or `"caution"`) to fail the run after the dataset is written. In a pipeline, a non-zero Actor exit status stops the step while the full report is still in the dataset — so the failing build tells you exactly which package blocked it.

## Limitations

- Public data only: no private registries, no SCA tool with commercial advisory feeds, no malware sandbox. `SAFE` means "no public signal is against it", not "audited source code".
- GitHub lookups use the anonymous 60 requests/hour quota unless `github_token` is set; if a supplied token is rejected, the Actor retries anonymously instead of dropping the repository signals. The verdict is unaffected either way — `github_status` shows `rate_limited`, `unauthorized` or `error`.
- `pypistats.org` rate-limits by IP (about 100 requests/hour). In large batches PyPI download counts may be `null`; scoring then skips adoption penalties rather than assuming zero.
- The typosquat comparison uses a curated list of ~50 popular packages per ecosystem, not the whole registry.
- Version-range resolution covers everyday selectors (`^`, `~`, `x`, `>=`, `<`, `||`, hyphen ranges, PEP 440 specifiers) but not every exotic npm range form.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest tests -q            # 88 offline unit tests, recorded fixtures
.venv/bin/python scripts/record_fixtures.py    # refresh fixtures from the live APIs
RUN_NETWORK_TESTS=1 .venv/bin/python -m pytest tests -q   # + live API and end-to-end Actor runs
.venv/bin/python scripts/verify_live.py --json verification/live-audit.json
```

Local pay-per-event run (no Apify account needed):

```bash
mkdir -p .local-run/storage/key_value_stores/default
echo '{"packages":["pypi:requests","pypi:urllib3==1.26.4","npm:express"]}' \
  > .local-run/storage/key_value_stores/default/INPUT.json
ACTOR_TEST_PAY_PER_EVENT=true APIFY_LOCAL_STORAGE_DIR=.local-run/storage python -m src
# results: .local-run/storage/datasets/default/*.json
# billing: .local-run/storage/datasets/charging-log/*.json
```

## Version

`0.1` — initial release. Requested versions, OSV data and download counts are captured at run time; re-run an audit instead of trusting a cached verdict.
