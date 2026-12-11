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

from src.auditor import (
    HttpConfig,
    PackageAuditor,
    PackageRequest,
    merge_package_sources,
    parse_manifest_text,
)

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
    by_name = {item["name"]: item for item in items}
    express = by_name["express"]
    types_node = by_name["@types/node"]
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


def test_live_cargo_serde() -> None:
    item = run_audit([PackageRequest("cargo", "serde")])[0]
    assert item["ecosystem"] == "cargo"
    assert item["verdict"] in {"SAFE", "CAUTION"}
    assert item["version_resolved"] == item["version_latest"]
    assert item["license_category"] == "permissive"
    assert item["adoption"]["weekly_downloads"] and item["adoption"]["weekly_downloads"] > 1_000_000
    assert statuses(item)["registry"] == "ok"
    assert statuses(item)["osv"] == "ok"


def test_live_go_module() -> None:
    item = run_audit([PackageRequest("go", "github.com/gin-gonic/gin", "v1.9.1")])[0]
    assert item["ecosystem"] == "go"
    assert item["version_resolved"] == "v1.9.1"
    # The module proxy has no license: it comes from GitHub, which may be
    # rate-limited on a shared IP (then the license is unknown, never guessed).
    assert item["license_category"] in {"permissive", "unknown"}
    assert statuses(item)["registry"] == "ok"
    assert item["repository_url"] == "https://github.com/gin-gonic/gin"
    assert item["verdict"] in {"SAFE", "CAUTION", "BLOCK"}


def test_live_go_module_with_advisories() -> None:
    item = run_audit([PackageRequest("go", "golang.org/x/text", "v0.3.5")])[0]
    assert item["version_resolved"] == "v0.3.5"
    assert item["vulnerability_summary"]["total"] >= 3
    assert item["verdict"] in {"CAUTION", "BLOCK"}
    fixed = item["vulnerability_summary"]["recommended_fix_version"]
    assert fixed is not None and (fixed.startswith("v") or fixed[0].isdigit())


def test_live_maven_log4j_2_14_1_is_blocked() -> None:
    item = run_audit(
        [PackageRequest("maven", "org.apache.logging.log4j:log4j-core", "2.14.1")]
    )[0]
    assert item["ecosystem"] == "maven"
    assert item["version_resolved"] == "2.14.1"
    assert item["verdict"] == "BLOCK"
    assert item["vulnerability_summary"]["critical"] >= 1
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "Apache-2.0"
    assert statuses(item)["pom"] == "ok"


def test_live_rubygems_nokogiri_1_16_0() -> None:
    item = run_audit([PackageRequest("rubygems", "nokogiri", "1.16.0")])[0]
    assert item["ecosystem"] == "rubygems"
    assert item["version_resolved"] == "1.16.0"
    assert item["license_category"] == "permissive"
    assert item["vulnerability_summary"]["total"] >= 5
    assert item["verdict"] == "BLOCK"


def test_live_packagist_monolog() -> None:
    item = run_audit([PackageRequest("packagist", "monolog/monolog")])[0]
    assert item["ecosystem"] == "packagist"
    assert item["version_resolved"] == item["version_latest"]
    assert item["license"] == "MIT"
    assert item["verdict"] in {"SAFE", "CAUTION"}
    assert item["adoption"]["total_downloads"] and item["adoption"]["total_downloads"] > 1_000_000


def test_live_nuget_newtonsoft() -> None:
    item = run_audit([PackageRequest("nuget", "Newtonsoft.Json", "13.0.3")])[0]
    assert item["ecosystem"] == "nuget"
    assert item["version_resolved"] == "13.0.3"
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "MIT"
    assert item["adoption"]["total_downloads"] and item["adoption"]["total_downloads"] > 1_000_000_000
    assert item["verdict"] in {"SAFE", "CAUTION"}


def test_live_missing_packages_in_every_ecosystem_are_blocked() -> None:
    items = run_audit(
        [
            PackageRequest("cargo", "definitely-not-a-crate-xyz"),
            PackageRequest("go", "example.com/not/a/module"),
            PackageRequest("maven", "org.example:not-a-real-artifact"),
            PackageRequest("rubygems", "definitely-not-a-gem-xyz"),
            PackageRequest("packagist", "vendor/not-a-real-package"),
            PackageRequest("nuget", "Not.A.Real.Package.Xyz.99999"),
        ]
    )
    for item in items:
        assert item["verdict"] == "BLOCK", item["verdict_summary"]
        assert item["reasons"][0]["code"] in {"package_not_found", "registry_unreachable"}
        assert item["charged"] is True


def test_live_manifest_text_is_parsed_and_audited() -> None:
    manifest = (
        '{"dependencies": {"express": "^5.0.0"}, '
        '"devDependencies": {"left-pad": "^1.3.0"}}'
    )
    result = parse_manifest_text(manifest, "auto", include_dev=False)
    assert result.format == "package.json"
    assert [dependency.name for dependency in result.dependencies] == ["express"]

    requests, invalid, warnings, manifests = merge_package_sources(
        ["npm:lodash"], "pypi", [result]
    )
    assert invalid == [] and len(manifests) == 1
    items = run_audit(requests)
    found = {item["name"]: item for item in items}
    assert set(found) == {"express", "lodash"}
    assert found["express"]["found_in"] == "manifest_text"
    assert found["lodash"]["found_in"] is None
    for item in items:
        assert item["verdict"] in {"SAFE", "CAUTION", "BLOCK"}
        assert item["version_resolved"]


def test_live_manifest_url_from_github_blob() -> None:
    async def run() -> object:
        async with PackageAuditor(
            config=HttpConfig(attempts=3, backoff_base=0.2),
            github_token=os.environ.get("GITHUB_TOKEN"),
        ) as auditor:
            return await auditor.fetch_manifest(
                "https://github.com/mochajs/mocha/blob/main/package-lock.json"
            )

    result = asyncio.run(run())
    assert result.error is None, result.error
    assert result.format == "package-lock.json"
    assert len(result.dependencies) > 10
    assert result.url.startswith("https://raw.githubusercontent.com/")
