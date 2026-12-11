"""Unit tests for the audit engine, run fully offline against recorded fixtures."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import httpx
import pytest
from support import (
    load_fixture,
    make_transport,
    now_fixed,
    npm_payload,
    pypi_payload,
)

from src.auditor import (
    HttpConfig,
    InvalidEntry,
    PackageAuditor,
    PackageRequest,
    classify_license,
    cvss3_base_score,
    invalid_entry_item,
    normalize_packages,
    npm_satisfies,
    parse_github_repo,
    parse_package_string,
    parse_semver,
    score_package,
    severity_from_cvss,
)

PYPI_REQUESTS = "https://pypi.org/pypi/requests/json"
PYPI_URLLIB3 = "https://pypi.org/pypi/urllib3/json"
PYPISTATS_REQUESTS = "https://pypistats.org/api/packages/requests/recent"
NPM_EXPRESS = "https://registry.npmjs.org/express"
NPM_DOWNLOADS_EXPRESS = "https://api.npmjs.org/downloads/point/last-week/express"
OSV_QUERY = "https://api.osv.dev/v1/query"
GITHUB_REQUESTS = "https://api.github.com/repos/psf/requests"


@contextlib.asynccontextmanager
async def open_auditor(transport: httpx.AsyncBaseTransport) -> AsyncIterator[PackageAuditor]:
    async with PackageAuditor(
        config=HttpConfig(attempts=2, backoff_base=0.0),
        transport=transport,
        sleep=_no_sleep,
        now=now_fixed,
    ) as auditor:
        yield auditor


async def _no_sleep(_: float) -> None:
    return None


def audit(transport: httpx.AsyncBaseTransport, request: PackageRequest) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        async with open_auditor(transport) as auditor:
            return await auditor.audit(request)

    return asyncio.run(run())


# ---------------------------------------------------------------------------
# input parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "ecosystem", "name", "version"),
    [
        ("pypi:requests", "pypi", "requests", None),
        ("requests", "pypi", "requests", None),
        ("pip:urllib3==1.26.4", "pypi", "urllib3", "1.26.4"),
        ("npm:express", "npm", "express", None),
        ("npm:express@4.19.2", "npm", "express", "4.19.2"),
        ("npm:@scope/pkg@1.2.3", "npm", "@scope/pkg", "1.2.3"),
        ("node:@scope/pkg", "npm", "@scope/pkg", None),
        ("npm:express@^4.17.0", "npm", "express", "^4.17.0"),
        ("pypi:urllib3>=1.26,<2", "pypi", "urllib3", ">=1.26,<2"),
    ],
)
def test_parse_package_string(text: str, ecosystem: str, name: str, version: str | None) -> None:
    request = parse_package_string(text)
    assert (request.ecosystem, request.name, request.version) == (ecosystem, name, version)


def test_bare_name_uses_default_ecosystem() -> None:
    assert parse_package_string("express", "npm").ecosystem == "npm"


@pytest.mark.parametrize(
    "text",
    ["", "pypi:", "pypi:bad name", "npm:bad/name", "npm:", "pypi:" + "a" * 300],
)
def test_invalid_package_strings(text: str) -> None:
    with pytest.raises(ValueError):
        parse_package_string(text)


def test_object_entries_are_supported() -> None:
    requests, invalid, warnings = normalize_packages(
        [
            {"ecosystem": "PyPI", "name": "requests"},
            {"ecosystem": "npm", "name": "express", "version": "4.19.2"},
            "npm:lodash",
            {"ecosystem": "maven", "name": "thing"},
            {"name": ""},
        ]
    )
    assert [r.ecosystem for r in requests] == ["pypi", "npm", "npm"]
    assert requests[1].version == "4.19.2"
    assert len(invalid) == 2
    assert warnings == []


def test_normalize_dedupes_and_caps() -> None:
    entries = ["pypi:requests", "pypi:Requests", "npm:express"] + [
        f"pypi:pkg-{index}" for index in range(250)
    ]
    requests, invalid, warnings = normalize_packages(entries)
    assert len(requests) == 200
    assert invalid == []
    assert any("duplicate" in warning for warning in warnings)
    assert any("first 200" in warning for warning in warnings)


# ---------------------------------------------------------------------------
# versions
# ---------------------------------------------------------------------------


def test_semver_parse_and_order() -> None:
    assert parse_semver("v1.2.3").raw == "v1.2.3"
    assert parse_semver("1.2") is not None
    assert parse_semver("not-a-version") is None
    assert parse_semver("1.2.3") < parse_semver("1.2.4")
    assert parse_semver("1.2.3-beta.1") < parse_semver("1.2.3")
    assert parse_semver("1.10.0") > parse_semver("1.9.9")


@pytest.mark.parametrize(
    ("version", "selector", "expected"),
    [
        ("1.2.3", "^1.2.0", True),
        ("2.0.0", "^1.2.0", False),
        ("1.2.9", "~1.2.3", True),
        ("1.3.0", "~1.2.3", False),
        ("4.19.2", "4.19.2", True),
        ("4.19.2", "4.19", True),
        ("4.19.2", ">=4.18.0 <5.0.0", True),
        ("5.3.0", ">=4.18.0 <5.0.0", False),
        ("1.5.0", "1.2.3 - 2.0.0", True),
        ("3.0.0", "1.2.3 - 2.0.0", False),
        ("2.1.0", "^1.0.0 || ^2.0.0", True),
        ("1.0.0", "*", True),
    ],
)
def test_npm_satisfies(version: str, selector: str, expected: bool) -> None:
    assert npm_satisfies(version, selector) is expected


# ---------------------------------------------------------------------------
# licenses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("candidates", "category", "spdx"),
    [
        (("MIT",), "permissive", "MIT"),
        (("Apache-2.0",), "permissive", "Apache-2.0"),
        (("BSD-3-Clause",), "permissive", "BSD-3-Clause"),
        (("ISC",), "permissive", None),
        (("MPL-2.0",), "copyleft_weak", "MPL-2.0"),
        (("LGPL-2.1-only",), "copyleft_weak", "LGPL-2.1-only"),
        (("GPL-3.0-only",), "copyleft_strong", "GPL-3.0-only"),
        (("AGPL-3.0",), "copyleft_strong", "AGPL-3.0"),
        (("GNU Affero General Public License v3",), "copyleft_strong", None),
        (("SSPL-1.0",), "copyleft_strong", "SSPL-1.0"),
        (("MIT OR GPL-3.0-only",), "permissive", "MIT OR GPL-3.0-only"),
        (("MIT AND GPL-3.0-only",), "copyleft_strong", None),
        ((["License :: OSI Approved :: Apache Software License"],), "permissive", "Apache-2.0"),
        ((["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"],), "copyleft_strong", None),
        ((None,), "unknown", None),
        (("UNKNOWN",), "unknown", None),
        (("Proprietary",), "unknown", None),
        (("Apache Software License",), "permissive", None),
    ],
)
def test_classify_license(candidates, category: str, spdx: str | None) -> None:
    info = classify_license(*candidates)
    assert info.category == category, (candidates, info)
    if spdx:
        assert info.spdx == spdx


def test_license_risk_labels() -> None:
    assert classify_license("MIT").risk == "low"
    assert classify_license("LGPL-2.1").risk == "medium"
    assert classify_license("AGPL-3.0").risk == "high"
    assert classify_license(None).risk == "unknown"


# ---------------------------------------------------------------------------
# CVSS
# ---------------------------------------------------------------------------


def test_cvss3_base_score_matches_reference_vectors() -> None:
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") == 7.5
    assert cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:N/I:H/A:N") == 4.4
    assert cvss3_base_score("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H") is None
    assert cvss3_base_score("not-a-vector") is None


def test_severity_bands() -> None:
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(7.5) == "high"
    assert severity_from_cvss(4.4) == "medium"
    assert severity_from_cvss(1.2) == "low"
    assert severity_from_cvss(None) == "unknown"


# ---------------------------------------------------------------------------
# repository URL parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/psf/requests", ("psf", "requests")),
        ("https://github.com/psf/requests.git", ("psf", "requests")),
        ("git+https://github.com/psf/requests.git", ("psf", "requests")),
        ("git://github.com/psf/requests.git", ("psf", "requests")),
        ("git@github.com:psf/requests.git", ("psf", "requests")),
        ("github:psf/requests", ("psf", "requests")),
        ("psf/requests", ("psf", "requests")),
        ("https://github.com/psf/requests/tree/main/src", ("psf", "requests")),
        ("https://gitlab.com/psf/requests", None),
        ("https://github.com/onlyowner", None),
        (None, None),
    ],
)
def test_parse_github_repo(url: str | None, expected) -> None:
    assert parse_github_repo(url) == expected


# ---------------------------------------------------------------------------
# full audits against recorded fixtures
# ---------------------------------------------------------------------------


def requests_routes() -> dict[str, Any]:
    return {
        PYPI_REQUESTS: load_fixture("pypi_requests.json"),
        PYPISTATS_REQUESTS: load_fixture("pypistats_requests.json"),
        OSV_QUERY: load_fixture("osv_requests.json"),
        GITHUB_REQUESTS: load_fixture("github_psf_requests.json"),
    }


def test_audit_requests_is_safe() -> None:
    item = audit(make_transport(requests_routes()), PackageRequest("pypi", "requests"))

    assert item["verdict"] == "SAFE"
    assert item["score"] >= 78
    assert item["name"] == "requests"
    assert item["version_resolved"] == "2.34.2"
    assert item["is_latest"] is True
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "Apache-2.0"
    assert item["vulnerability_summary"]["total"] == 0
    assert item["adoption"]["weekly_downloads"] == 355_939_225
    assert item["github"]["stars"] == 54_895
    assert item["slopsquatting_risk"] == "low"
    assert item["charged"] is True
    assert item["lookup_completed"] is True
    assert {source["name"]: source["status"] for source in item["sources"]} == {
        "registry": "ok",
        "downloads": "ok",
        "osv": "ok",
        "github": "ok",
    }
    assert "Safe to install requests@2.34.2" in item["recommended_action"]
    json.dumps(item)  # must be dataset-serializable


def test_audit_vulnerable_old_version_is_blocked() -> None:
    routes = {
        PYPI_URLLIB3: load_fixture("pypi_urllib3.json"),
        OSV_QUERY: load_fixture("osv_urllib3_1_26_4.json"),
    }
    item = audit(
        make_transport(routes), PackageRequest("pypi", "urllib3", "1.26.4")
    )

    assert item["verdict"] == "BLOCK"
    assert item["score"] < 45
    assert item["version_resolved"] == "1.26.4"
    assert item["is_latest"] is False
    assert item["license_category"] == "permissive"
    summary = item["vulnerability_summary"]
    assert summary["total"] >= 10
    assert summary["high"] + summary["critical"] >= 1
    assert summary["fix_available"] is True
    assert summary["recommended_fix_version"] is not None
    # recommendations always clear every advisory, so they move past 1.26.x
    assert summary["recommended_fix_version"] != "1.26.4"
    severities = {vuln["severity"] for vuln in item["vulnerabilities"]}
    assert "high" in severities
    # every advisory keeps its identifiers and links
    first = item["vulnerabilities"][0]
    assert first["id"] and first["url"].startswith("https://")
    assert any(reason["code"] == "known_vulnerabilities" for reason in item["reasons"])
    assert item["verdict_summary"].startswith("BLOCK")


def test_audit_missing_package_blocks_and_charges() -> None:
    item = audit(
        make_transport({}),
        PackageRequest("pypi", "definitely-not-a-real-pkg-99999"),
    )

    assert item["verdict"] == "BLOCK"
    assert item["score"] == 0
    assert item["slopsquatting_risk"] == "high"
    assert item["slopsquatting_signals"] == ["package not found in the public registry"]
    assert item["reasons"][0]["code"] == "package_not_found"
    assert item["lookup_completed"] is True
    assert item["charged"] is True


def test_audit_timeout_is_unknown_and_free() -> None:
    item = audit(
        make_transport({}, timeout_urls=(PYPI_REQUESTS,)),
        PackageRequest("pypi", "requests"),
    )

    assert item["verdict"] == "UNKNOWN"
    assert item["score"] is None
    assert item["charged"] is False
    assert item["lookup_completed"] is False
    assert item["sources"][0]["status"] == "timeout"


def test_audit_rate_limit_is_unknown_and_free() -> None:
    routes = {
        PYPI_REQUESTS: (
            429,
            {"error": "rate limited"},
        )
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "requests"))
    assert item["verdict"] == "UNKNOWN"
    assert item["charged"] is False
    assert item["sources"][0]["status"] == "rate_limited"


def test_github_rate_limit_degrades_gracefully() -> None:
    routes = requests_routes()
    routes[GITHUB_REQUESTS] = httpx.Response(
        403,
        json={"message": "API rate limit exceeded"},
        headers={"x-ratelimit-remaining": "0"},
    )
    item = audit(make_transport(routes), PackageRequest("pypi", "requests"))

    assert item["verdict"] == "SAFE"
    assert item["github"]["github_status"] == "rate_limited"
    assert item["maintenance"]["archived"] is False


def test_osv_outage_caps_verdict_at_caution() -> None:
    routes = requests_routes()
    routes[OSV_QUERY] = httpx.Response(503, json={"error": "unavailable"})
    item = audit(make_transport(routes), PackageRequest("pypi", "requests"))

    assert item["verdict"] == "CAUTION"
    assert any(
        reason["code"] == "vulnerability_feed_unavailable" for reason in item["reasons"]
    )


def test_audit_npm_latest_express() -> None:
    routes = {
        NPM_EXPRESS: load_fixture("npm_express.json"),
        NPM_DOWNLOADS_EXPRESS: load_fixture("npm_downloads_express.json"),
        OSV_QUERY: load_fixture("osv_npm_express.json"),
    }
    item = audit(make_transport(routes), PackageRequest("npm", "express"))

    assert item["version_resolved"] == "5.3.0"
    assert item["license_category"] == "permissive"
    assert item["adoption"]["weekly_downloads"] == 225_364_275
    assert item["verdict"] in {"SAFE", "CAUTION"}
    assert item["sources"][0]["url"] == NPM_EXPRESS


def test_audit_npm_range_resolves_to_highest_match() -> None:
    routes = {
        NPM_EXPRESS: load_fixture("npm_express.json"),
        NPM_DOWNLOADS_EXPRESS: load_fixture("npm_downloads_express.json"),
        OSV_QUERY: load_fixture("osv_npm_express.json"),
    }
    item = audit(
        make_transport(routes), PackageRequest("npm", "express", "^4.17.0")
    )
    assert item["version_resolved"] == "4.22.3"
    assert item["is_latest"] is False
    assert any(reason["code"] == "outdated_version" for reason in item["reasons"])


def test_audit_pypi_specifier_resolves_to_highest_match() -> None:
    routes = {
        PYPI_REQUESTS: load_fixture("pypi_requests.json"),
        PYPISTATS_REQUESTS: load_fixture("pypistats_requests.json"),
        OSV_QUERY: load_fixture("osv_requests.json"),
    }
    item = audit(
        make_transport(routes), PackageRequest("pypi", "requests", ">=2.30,<2.31")
    )
    assert item["version_resolved"] == "2.30.0"
    assert item["is_latest"] is False


def test_unknown_version_blocks() -> None:
    routes = {
        PYPI_REQUESTS: load_fixture("pypi_requests.json"),
    }
    item = audit(
        make_transport(routes), PackageRequest("pypi", "requests", "9.9.9")
    )
    assert item["verdict"] == "BLOCK"
    assert item["score"] == 5
    assert item["reasons"][0]["code"] == "version_not_found"
    assert item["charged"] is True
    assert "2.34.2" in item["recommended_action"]


def test_typosquat_of_popular_package_is_flagged() -> None:
    payload = pypi_payload(name="reqeusts", version="0.1.0", first_release_days_ago=5)
    routes = {
        "https://pypi.org/pypi/reqeusts/json": payload,
        "https://pypistats.org/api/packages/reqeusts/recent": {
            "data": {"last_day": 1, "last_week": 7, "last_month": 30}
        },
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "reqeusts"))

    assert item["verdict"] == "BLOCK"
    assert item["slopsquatting_risk"] == "high"
    codes = {reason["code"] for reason in item["reasons"]}
    assert "typosquatting_suspicion" in codes
    assert any("first published" in signal for signal in item["slopsquatting_signals"])


def test_brand_new_low_download_package_is_high_risk() -> None:
    payload = pypi_payload(name="totally-new-helper", version="0.0.1", first_release_days_ago=3)
    routes = {
        "https://pypi.org/pypi/totally-new-helper/json": payload,
        "https://pypistats.org/api/packages/totally-new-helper/recent": {
            "data": {"last_day": 0, "last_week": 12, "last_month": 40}
        },
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "totally-new-helper"))
    assert item["verdict"] == "BLOCK"
    assert item["slopsquatting_risk"] == "high"


def test_deprecated_npm_package_is_caution_at_most() -> None:
    payload = npm_payload(
        name="old-helper",
        version="1.2.0",
        deprecated="use new-helper instead",
        versions={"1.0.0": 1200, "1.2.0": 800},
    )
    routes = {
        "https://registry.npmjs.org/old-helper": payload,
        "https://api.npmjs.org/downloads/point/last-week/old-helper": {"downloads": 4_000_000},
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("npm", "old-helper"))
    assert item["maintenance"]["deprecated"] is True
    assert item["verdict"] == "CAUTION"
    assert any(reason["code"] == "deprecated_package" for reason in item["reasons"])


def test_strong_copyleft_is_never_safe() -> None:
    payload = pypi_payload(
        name="agpl-lib", version="2.0.0", license_text="AGPL-3.0", first_release_days_ago=1500
    )
    routes = {
        "https://pypi.org/pypi/agpl-lib/json": payload,
        "https://pypistats.org/api/packages/agpl-lib/recent": {
            "data": {"last_week": 5_000_000}
        },
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "agpl-lib"))
    assert item["license_category"] == "copyleft_strong"
    assert item["verdict"] == "CAUTION"
    assert "license review" in item["recommended_action"]


def test_yanked_version_blocks() -> None:
    payload = pypi_payload(
        name="yanked-pkg",
        version="1.0.0",
        versions={"0.9.0": 500, "1.0.0": 400},
        yanked=True,
    )
    routes = {
        "https://pypi.org/pypi/yanked-pkg/json": payload,
        "https://pypistats.org/api/packages/yanked-pkg/recent": {"data": {"last_week": 900_000}},
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "yanked-pkg"))
    assert item["maintenance"]["yanked"] is True
    assert item["verdict"] == "BLOCK"
    assert any(reason["code"] == "yanked_release" for reason in item["reasons"])


# ---------------------------------------------------------------------------
# audit_many / caching / invalid entries
# ---------------------------------------------------------------------------


def test_audit_many_returns_every_package_and_reuses_cache() -> None:
    calls: list[str] = []
    transport = make_transport(requests_routes(), calls=calls)

    async def run() -> list[dict[str, Any]]:
        async with open_auditor(transport) as auditor:
            return await auditor.audit_many(
                [
                    PackageRequest("pypi", "requests"),
                    PackageRequest("pypi", "definitely-missing-pkg"),
                    PackageRequest("pypi", "requests"),
                ],
                concurrency=3,
            )

    items = asyncio.run(run())
    assert sorted(item["verdict"] for item in items) == ["BLOCK", "SAFE", "SAFE"]
    assert len({item["canonical_key"] for item in items}) == 2
    # the duplicated package hits the registry once
    assert sum(1 for call in calls if call.endswith(PYPI_REQUESTS)) == 1


def test_audit_many_survives_unexpected_errors() -> None:
    transport = make_transport(
        requests_routes(),
        errors={PYPI_REQUESTS: RuntimeError("boom")},
    )

    async def run() -> list[dict[str, Any]]:
        async with open_auditor(transport) as auditor:
            return await auditor.audit_many([PackageRequest("pypi", "requests")])

    items = asyncio.run(run())
    assert items[0]["verdict"] == "UNKNOWN"
    assert items[0]["charged"] is False


def test_invalid_entry_item_is_free() -> None:
    item = invalid_entry_item(InvalidEntry(raw="pypi:", error="no package name"))
    assert item["verdict"] == "UNKNOWN"
    assert item["charged"] is False
    assert item["reasons"][0]["code"] == "invalid_input"
    assert item["raw_input"] == "pypi:"


# ---------------------------------------------------------------------------
# scoring invariants
# ---------------------------------------------------------------------------


def test_scoring_is_monotonic_on_risk_signals() -> None:
    base_payload = pypi_payload(
        name="stable-lib",
        version="3.0.0",
        versions={"1.0.0": 2000, "3.0.0": 30},
    )
    from src.auditor import parse_pypi_payload  # local import keeps the test readable

    metadata = parse_pypi_payload("stable-lib", base_payload)
    clean = score_package(
        metadata=metadata,
        resolved_version="3.0.0",
        is_latest=True,
        vulnerabilities=[],
        weekly_downloads=10_000_000,
        downloads_source="test",
        github=None,
        now=now_fixed(),
    )
    assert clean.verdict == "SAFE"
    assert clean.score == 100

    unknown_license_payload = pypi_payload(
        name="stable-lib", version="3.0.0", license_text=None, versions={"1.0.0": 2000, "3.0.0": 30}
    )
    unknown_meta = parse_pypi_payload("stable-lib", unknown_license_payload)
    unknown = score_package(
        metadata=unknown_meta,
        resolved_version="3.0.0",
        is_latest=True,
        vulnerabilities=[],
        weekly_downloads=10_000_000,
        downloads_source="test",
        github=None,
        now=now_fixed(),
    )
    assert unknown.score < clean.score
    assert unknown.license.category == "unknown"


def test_critical_vulnerability_always_blocks() -> None:
    from src.auditor import Vulnerability, parse_pypi_payload

    metadata = parse_pypi_payload(
        "stable-lib",
        pypi_payload(name="stable-lib", version="3.0.0", versions={"1.0.0": 2000, "3.0.0": 30}),
    )
    critical = Vulnerability(
        id="GHSA-aaaa-bbbb-cccc",
        severity="critical",
        cvss_score=9.8,
        summary="remote code execution",
        fixed_versions=["3.0.1"],
    )
    result = score_package(
        metadata=metadata,
        resolved_version="3.0.0",
        is_latest=True,
        vulnerabilities=[critical],
        weekly_downloads=10_000_000,
        downloads_source="test",
        github={"archived": False, "stars": 5000},
        now=now_fixed(),
    )
    assert result.verdict == "BLOCK"
    # 3.0.1 is the OSV fix but it was never published, so no target is offered
    assert result.update_target is None


def test_days_since_release_uses_audit_time() -> None:
    from src.auditor import days_between

    assert days_between(now_fixed(), now_fixed() - timedelta(days=10)) == 10
    assert days_between(now_fixed(), None) is None


def test_old_niche_package_is_caution_not_block() -> None:
    """A decade-old package with few downloads is a warning, not a squat."""
    payload = pypi_payload(
        name="ancient-utility",
        version="0.9.1",
        versions={"0.9.1": 4000},
        first_release_days_ago=4000,
    )
    routes = {
        "https://pypi.org/pypi/ancient-utility/json": payload,
        "https://pypistats.org/api/packages/ancient-utility/recent": {
            "data": {"last_week": 40}
        },
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "ancient-utility"))
    assert item["slopsquatting_risk"] == "medium"
    assert item["verdict"] == "CAUTION"


def test_download_stats_outage_does_not_fake_low_adoption() -> None:
    """pypistats rate limits; an unknown download count must not be scored as 0."""
    payload = pypi_payload(name="quiet-lib", version="1.0.0", versions={"1.0.0": 200})
    routes = {
        "https://pypi.org/pypi/quiet-lib/json": payload,
        "https://pypistats.org/api/packages/quiet-lib/recent": httpx.Response(429, json={}),
        OSV_QUERY: {"vulns": []},
    }
    item = audit(make_transport(routes), PackageRequest("pypi", "quiet-lib"))
    assert item["adoption"]["weekly_downloads"] is None
    assert item["sources"][1]["status"] == "rate_limited"
    assert not any(
        reason["code"] in {"very_low_downloads", "low_downloads"} for reason in item["reasons"]
    )


def test_invalid_github_token_falls_back_to_anonymous() -> None:
    """A rejected token must not wipe out repository signals."""

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == GITHUB_REQUESTS:
            if request.headers.get("authorization"):
                return httpx.Response(401, json={"message": "Bad credentials"})
            return httpx.Response(200, json=load_fixture("github_psf_requests.json"))
        routes = requests_routes()
        entry = routes.get(url)
        if entry is None:
            return httpx.Response(404, json={"error": "not found"})
        return httpx.Response(200, json=entry)

    transport = httpx.MockTransport(handler)

    async def run() -> dict[str, Any]:
        async with PackageAuditor(
            config=HttpConfig(attempts=1, backoff_base=0.0),
            transport=transport,
            sleep=_no_sleep,
            now=now_fixed,
            github_token="expired-token",
        ) as auditor:
            return await auditor.audit(PackageRequest("pypi", "requests"))

    item = asyncio.run(run())
    assert {source["name"]: source["status"] for source in item["sources"]}["github"] == "ok"
    assert item["github"]["github_status"] == "ok"
    assert item["github"]["stars"] == 54_895
