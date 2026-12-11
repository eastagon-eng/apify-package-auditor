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
    PackageAuditor,
    invalid_entry_item,
    iso,
    normalize_packages,
    utcnow,
)

PAY_PER_EVENT_NAME = "package-audited"
MAX_CONCURRENCY = 10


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
) -> dict[str, Any]:
    counts = {VERDICT_BLOCK: 0, VERDICT_CAUTION: 0, VERDICT_UNKNOWN: 0}
    for item in items:
        verdict = item.get("verdict")
        if verdict in counts:
            counts[verdict] += 1
        elif verdict:
            counts[verdict] = counts.get(verdict, 0) + 1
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
        {"key": item.get("canonical_key") or item.get("name"), "error": (item.get("reasons") or [{}])[0].get("message")}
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
        "blocked_packages": blocked,
        "caution_packages": cautioned,
        "failed_lookups": failed,
        "invalid_entries": [{"input": str(entry.raw), "error": entry.error} for entry in invalid],
        "warnings": warnings,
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
        "verified_against": [
            "pypi.org/pypi/{name}/json",
            "registry.npmjs.org/{name}",
            "api.osv.dev/v1/query",
            "api.npmjs.org/downloads/point/last-week/{name}",
            "pypistats.org/api/packages/{name}/recent",
            "api.github.com/repos/{owner}/{repo}",
        ],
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

        requests, invalid, warnings = normalize_packages(
            raw_input.get("packages"), raw_input.get("default_ecosystem") or "pypi"
        )
        concurrency = _as_int(raw_input.get("concurrency"), 5, 1, MAX_CONCURRENCY)
        fail_on_verdict = str(raw_input.get("fail_on_verdict") or "none").strip().lower()
        if fail_on_verdict not in {"none", "block", "caution", "unknown"}:
            fail_on_verdict = "none"
        include_stats = _as_bool(raw_input.get("include_download_stats"), True)
        github_token = raw_input.get("github_token") or os.environ.get("GITHUB_TOKEN")

        if not requests and not invalid:
            message = (
                f"input.packages is empty: pass 1-{MAX_PACKAGES} entries such as "
                "'pypi:requests' or 'npm:express@4.19.2'"
            )
            Actor.log.error(message)
            Actor.status_message = message
            Actor.exit_code = 1
            return
        if invalid and not requests:
            Actor.log.warning("No valid package entries; nothing was billed.")

        Actor.log.info(
            "Auditing %d package(s) (concurrency=%d, default_ecosystem=%s)",
            len(requests),
            concurrency,
            raw_input.get("default_ecosystem") or "pypi",
        )

        auditor = PackageAuditor(
            config=HttpConfig(),
            github_token=github_token,
            downloads_enabled=include_stats,
        )

        items: list[dict[str, Any]] = []
        charged_count = 0
        budget_stopped = False

        async with auditor:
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
        )
        summary["budget_stopped"] = budget_stopped
        summary["packages_not_audited"] = max(0, len(requests) - len([i for i in items if i.get("ecosystem")]))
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
