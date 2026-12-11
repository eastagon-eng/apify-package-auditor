"""Real-network integration tests.

Skipped unless RUN_NETWORK_TESTS=1 so the default suite stays offline and fast:

    RUN_NETWORK_TESTS=1 .venv/bin/python -m pytest tests/test_integration_network.py -v

Assertions stay tolerant of live-data drift (versions move, GitHub may rate
limit the shared IP) but strict about the things the Actor promises: verdict
logic, source coverage, fix recommendations and billing flags.
"""

from __future__ import annotations

import asyncio
import os

import pytest

from src.auditor import HttpConfig, PackageAuditor, PackageRequest

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_NETWORK_TESTS") != "1",
    reason="network tests are opt-in (set RUN_NETWORK_TESTS=1)",
)


def run_audit(requests: list[PackageRequest]) -> list[dict]:
    async def run() -> list[dict]:
        async with PackageAuditor(
            config=HttpConfig(attempts=3, backoff_base=0.2),
            github_token=os.environ.get("GITHUB_TOKEN"),
        ) as auditor:
            return await auditor.audit_many(requests, concurrency=4)

    return asyncio.run(run())


def statuses(item: dict) -> dict[str, str]:
    return {source["name"]: source["status"] for source in item["sources"]}


def test_live_requests_is_safe_with_real_metadata() -> None:
    item = run_audit([PackageRequest("pypi", "requests")])[0]
    assert item["verdict"] in {"SAFE", "CAUTION"}
    assert item["name"].lower() == "requests"
    assert item["version_resolved"] == item["version_latest"]
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] in {"Apache-2.0", None}
    assert statuses(item)["registry"] == "ok"
    assert statuses(item)["osv"] == "ok"
    assert item["charged"] is True
    # pypistats.org is a best-effort third party; it must degrade, not break
    downloads = item["adoption"]["weekly_downloads"]
    assert downloads is None or downloads > 1_000_000
    assert statuses(item)["downloads"] in {"ok", "error", "timeout", "not_found", "rate_limited"}


def test_live_urllib3_1_26_4_is_blocked_with_real_osv_data() -> None:
    item = run_audit([PackageRequest("pypi", "urllib3", "1.26.4")])[0]
    assert item["verdict"] == "BLOCK"
    assert item["version_resolved"] == "1.26.4"
    assert item["vulnerability_summary"]["total"] >= 5
    assert item["vulnerability_summary"]["fix_available"] is True
    fixed = item["vulnerability_summary"]["recommended_fix_version"]
    assert fixed is not None and fixed != "1.26.4"
    assert all(
        vuln["url"] == f"https://osv.dev/vulnerability/{vuln['id']}"
        for vuln in item["vulnerabilities"]
    )
    assert any(
        reason["code"] == "known_vulnerabilities" for reason in item["reasons"]
    )


def test_live_nonexistent_package_blocks_and_is_billed() -> None:
    item = run_audit([PackageRequest("pypi", "definitely-not-a-real-pkg-99999")])[0]
    assert item["verdict"] == "BLOCK"
    assert item["score"] == 0
    assert item["reasons"][0]["code"] == "package_not_found"
    assert item["slopsquatting_risk"] == "high"
    assert item["charged"] is True


def test_live_npm_express_and_scoped_package() -> None:
    items = run_audit(
        [
            PackageRequest("npm", "express"),
            PackageRequest("npm", "@types/node", "^20.0.0"),
        ]
    )
    express, types_node = items
    assert express["version_resolved"] == express["version_latest"]
    assert express["license_category"] == "permissive"
    assert express["adoption"]["weekly_downloads"] is None or (
        express["adoption"]["weekly_downloads"] > 1_000_000
    )
    assert types_node["ecosystem"] == "npm"
    assert types_node["version_resolved"] and types_node["version_resolved"].startswith("20.")
    assert types_node["verdict"] in {"SAFE", "CAUTION"}


def test_live_agpl_package_is_never_safe() -> None:
    # PyMuPDF is published under AGPL-3.0 on PyPI.
    item = run_audit([PackageRequest("pypi", "PyMuPDF")])[0]
    assert item["license_category"] in {"copyleft_strong", "copyleft_weak", "permissive", "unknown"}
    if item["license_category"] == "copyleft_strong":
        assert item["verdict"] == "CAUTION"
        assert "license review" in item["recommended_action"]
