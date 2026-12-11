"""Apify Actor entry point: package security / license / slopsquatting audit."""

from __future__ import annotations

import os
from typing import Any

from apify import Actor

from .auditor import (
    MAX_PACKAGES,
    VERDICT_BLOCK,
    VERDICT_CAUTION,
    VERDICT_UNKNOWN,
    HttpConfig,
    InvalidEntry,
    ManifestResult,
    PackageAuditor,
    invalid_entry_item,
    iso,
    merge_package_sources,
    parse_manifest_text,
    utcnow,
)

PAY_PER_EVENT_NAME = "package-audited"
MAX_CONCURRENCY = 10

VERIFIED_AGAINST = [
    "pypi.org/pypi/{name}/json",
    "registry.npmjs.org/{name}",
    "crates.io/api/v1/crates/{name}",
    "proxy.golang.org/{module}/@v/list",
    "repo1.maven.org/maven2/{group}/{artifact}/maven-metadata.xml",
    "rubygems.org/api/v1/gems/{name}.json",
    "repo.packagist.org/p2/{vendor}/{package}.json",
    "api.nuget.org/v3/registration5-semver1/{name}/index.json",
    "api.osv.dev/v1/query",
    "api.npmjs.org/downloads/point/last-week/{name}",
    "pypistats.org/api/packages/{name}/recent",
    "api.github.com/repos/{owner}/{repo}",
]


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _as_int(value: Any, default: int, low: int, high: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def build_summary(
    items: list[dict[str, Any]],
    invalid: list[InvalidEntry],
    warnings: list[str],
    charged_count: int,
    fail_on_verdict: str,
    requested_count: int,
    manifests: list[ManifestResult] | None = None,
) -> dict[str, Any]:
    counts = {VERDICT_BLOCK: 0, VERDICT_CAUTION: 0, VERDICT_UNKNOWN: 0}
    ecosystems: dict[str, int] = {}
    for item in items:
        verdict = item.get("verdict")
        if verdict in counts:
            counts[verdict] += 1
        elif verdict:
            counts[verdict] = counts.get(verdict, 0) + 1
        ecosystem = item.get("ecosystem")
        if ecosystem:
            ecosystems[ecosystem] = ecosystems.get(ecosystem, 0) + 1
    safe = sum(1 for item in items if item.get("verdict") == "SAFE")
    blocked = [
        {
            "key": item.get("canonical_key") or item.get("name"),
            "reason": (item.get("reasons") or [{}])[0].get("code"),
        }
        for item in items
        if item.get("verdict") == VERDICT_BLOCK
    ]
    cautioned = [
        {
            "key": item.get("canonical_key") or item.get("name"),
            "reason": (item.get("reasons") or [{}])[0].get("code"),
        }
        for item in items
        if item.get("verdict") == VERDICT_CAUTION
    ]
    failed = [
        {
            "key": item.get("canonical_key") or item.get("name"),
            "error": (item.get("reasons") or [{}])[0].get("message"),
        }
        for item in items
        if item.get("verdict") == VERDICT_UNKNOWN
    ]
    return {
        "audited_at": iso(utcnow()),
        "packages_requested": requested_count,
        "packages_audited": sum(1 for item in items if item.get("lookup_completed")),
        "safe": safe,
        "caution": counts.get(VERDICT_CAUTION, 0),
        "blocked": counts.get(VERDICT_BLOCK, 0),
        "unknown": counts.get(VERDICT_UNKNOWN, 0),
        "ecosystems": ecosystems,
        "manifests": [manifest.to_summary() for manifest in (manifests or [])],
        "blocked_packages": blocked,
        "caution_packages": cautioned,
        "failed_lookups": failed,
        "invalid_entries": [{"input": str(entry.raw), "error": entry.error} for entry in invalid],
        "warnings": warnings,
        "limits": {"max_packages": MAX_PACKAGES},
        "billing": {
            "event": PAY_PER_EVENT_NAME,
            "charged_events": charged_count,
            "note": (
                "one event per package whose registry lookup completed; failed lookups, "
                "rate limits and invalid input are free"
            ),
        },
        "gate": {
            "fail_on_verdict": fail_on_verdict,
            "should_fail": _gate_triggered(fail_on_verdict, items),
        },
        "verified_against": VERIFIED_AGAINST,
        "disclaimer": (
            "Signals are derived from public registry, OSV and GitHub data at audit time. "
            "They are decision support, not a security guarantee; a SAFE verdict does not "
            "replace code review or an SCA tool with private advisory feeds."
        ),
    }


def _gate_triggered(fail_on_verdict: str, items: list[dict[str, Any]]) -> bool:
    verdicts = {item.get("verdict") for item in items}
    if fail_on_verdict == "block":
        return VERDICT_BLOCK in verdicts
    if fail_on_verdict == "caution":
        return bool(verdicts & {VERDICT_BLOCK, VERDICT_CAUTION})
    if fail_on_verdict == "unknown":
        return bool(verdicts & {VERDICT_BLOCK, VERDICT_CAUTION, VERDICT_UNKNOWN})
    return False


async def main() -> None:
    async with Actor:
        raw_input = await Actor.get_input() or {}

        default_ecosystem = raw_input.get("default_ecosystem") or "pypi"
        concurrency = _as_int(raw_input.get("concurrency"), 5, 1, MAX_CONCURRENCY)
        fail_on_verdict = str(raw_input.get("fail_on_verdict") or "none").strip().lower()
        if fail_on_verdict not in {"none", "block", "caution", "unknown"}:
            fail_on_verdict = "none"
        include_stats = _as_bool(raw_input.get("include_download_stats"), True)
        include_dev = _as_bool(raw_input.get("include_dev_dependencies"), True)
        manifest_format = str(raw_input.get("manifest_format") or "auto")
        manifest_text = raw_input.get("manifest_text")
        manifest_url = raw_input.get("manifest_url")
        github_token = raw_input.get("github_token") or os.environ.get("GITHUB_TOKEN")

        auditor = PackageAuditor(
            config=HttpConfig(),
            github_token=github_token,
            downloads_enabled=include_stats,
        )

        manifests: list[ManifestResult] = []
        async with auditor:
            if isinstance(manifest_url, str) and manifest_url.strip():
                Actor.log.info("Reading manifest from %s", manifest_url.strip())
                manifests.append(
                    await auditor.fetch_manifest(manifest_url.strip(), manifest_format, include_dev)
                )
            elif manifest_url:
                Actor.log.warning("manifest_url is not a string; skipped.")
            if isinstance(manifest_text, str) and manifest_text.strip():
                manifests.append(
                    parse_manifest_text(
                        manifest_text, manifest_format, include_dev, source="manifest_text"
                    )
                )
            elif manifest_text:
                Actor.log.warning("manifest_text is not a string; skipped.")

            requests, invalid, warnings, _ = merge_package_sources(
                raw_input.get("packages"), default_ecosystem, manifests
            )
            for manifest in manifests:
                if manifest.error:
                    warnings.append(f"{manifest.source} manifest: {manifest.error}")
                warnings.extend(manifest.warnings)

            if not requests and not invalid:
                detail = ""
                if manifests:
                    reasons = "; ".join(
                        manifest.error
                        for manifest in manifests
                        if manifest.error
                    )
                    detail = (
                        f" Manifest problem: {reasons}."
                        if reasons
                        else " The manifest produced no dependencies."
                    )
                message = (
                    f"no packages to audit: pass 1-{MAX_PACKAGES} entries such as 'pypi:requests', "
                    "'npm:express@4.19.2' or "
                    "'maven:org.apache.logging.log4j:log4j-core@2.14.1', or a manifest through "
                    "manifest_text / manifest_url (package.json, package-lock.json, "
                    "requirements.txt, pyproject.toml, Cargo.toml, go.mod, pom.xml, Gemfile, "
                    "composer.json)." + detail
                )
                Actor.log.error(message)
                Actor.status_message = message
                Actor.exit_code = 1
                return
            if invalid and not requests:
                Actor.log.warning("No valid package entries; nothing was billed.")

            for manifest in manifests:
                Actor.log.info(
                    "Manifest %s (%s): %d dependencies read, %d entries skipped",
                    manifest.source,
                    manifest.format or "unknown format",
                    len(manifest.dependencies),
                    len(manifest.skipped),
                )
                if manifest.error:
                    Actor.log.warning("Manifest error: %s", manifest.error)

            ecosystem_counts: dict[str, int] = {}
            for request in requests:
                ecosystem_counts[request.ecosystem] = ecosystem_counts.get(request.ecosystem, 0) + 1
            Actor.log.info(
                "Auditing %d package(s) (concurrency=%d, ecosystems=%s)",
                len(requests),
                concurrency,
                ", ".join(f"{key}={value}" for key, value in sorted(ecosystem_counts.items())),
            )

            items: list[dict[str, Any]] = []
            charged_count = 0
            budget_stopped = False

            async for item in auditor.audit_stream(requests, concurrency=concurrency):
                # Store first, then bill: a user is never charged for a result
                # they cannot read, and an aborted run keeps what it produced.
                await Actor.push_data(item)
                items.append(item)
                if not item.get("charged"):
                    continue
                resolved = item.get("version_resolved") or item.get("version_requested") or "latest"
                idempotency_key = f"{item.get('ecosystem')}:{item.get('name')}@{resolved}"
                try:
                    charge_result = await Actor.charge(
                        event_name=PAY_PER_EVENT_NAME, idempotency_key=idempotency_key
                    )
                    charged_count += int(getattr(charge_result, "charged_count", 0) or 0)
                    if getattr(charge_result, "event_charge_limit_reached", False):
                        budget_stopped = True
                        Actor.log.warning(
                            "User spending limit reached after %d package(s); stopping before "
                            "auditing the remaining %d.",
                            len(items),
                            len(requests) - len(items),
                        )
                        break
                except Exception as exc:  # billing must never lose a finished audit
                    Actor.log.warning("Charging failed for %s: %s", idempotency_key, exc)

        for entry in invalid:
            item = invalid_entry_item(entry)
            await Actor.push_data(item)
            items.append(item)

        summary = build_summary(
            items,
            invalid,
            warnings,
            charged_count,
            fail_on_verdict,
            requested_count=len(requests) + len(invalid),
            manifests=manifests,
        )
        summary["budget_stopped"] = budget_stopped
        summary["packages_not_audited"] = max(
            0, len(requests) - len([i for i in items if i.get("ecosystem")])
        )
        await Actor.set_value("SUMMARY", summary)
        await Actor.set_value("OUTPUT", summary)

        Actor.log.info(
            "Done: %d audited | SAFE %d | CAUTION %d | BLOCK %d | UNKNOWN %d | charged events %d",
            summary["packages_audited"],
            summary["safe"],
            summary["caution"],
            summary["blocked"],
            summary["unknown"],
            charged_count,
        )

        if summary["gate"]["should_fail"]:
            Actor.log.warning(
                "Gate fail_on_verdict=%s triggered: blocked=%s caution=%s unknown=%s",
                fail_on_verdict,
                summary["blocked"],
                summary["caution"],
                summary["unknown"],
            )
            Actor.status_message = (
                f"Gate triggered: {summary['blocked']} blocked, {summary['caution']} caution, "
                f"{summary['unknown']} unknown package(s)."
            )
            Actor.exit_code = 1
