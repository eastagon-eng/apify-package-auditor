"""Offline tests for the eight registry integrations.

Real, trimmed API responses are replayed through httpx.MockTransport, so the
parsers, version resolvers, OSV ecosystem mapping and scoring run exactly as in
production without touching the network.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from support import load_fixture, load_text, make_transport, now_fixed

from src.auditor import (
    HttpConfig,
    PackageAuditor,
    PackageMetadata,
    PackageRequest,
    escape_go_module_path,
    go_repository_url,
    loose_satisfies,
    maven_pom_url,
    maven_search_url,
    parse_maven_metadata,
    parse_nuspec,
    parse_osv_vulnerabilities,
    parse_pom_metadata,
    pick_highest_loose,
    resolve_version,
    scm_repository_url,
)

OSV = "https://api.osv.dev/v1/query"
CRATES_SERDE = "https://crates.io/api/v1/crates/serde"
CRATES_TIME = "https://crates.io/api/v1/crates/time"
GO_GIN = "https://proxy.golang.org/github.com/gin-gonic/gin"
GO_X_TEXT = "https://proxy.golang.org/golang.org/x/text"
MAVEN_BASE = "https://repo1.maven.org/maven2/org/apache/logging/log4j"
NUGET_SEARCH = (
    "https://azuresearch-usnc.nuget.org/query?q=packageid:newtonsoft.json"
    "&prerelease=true&semVerLevel=2.0.0&take=1"
)
NUGET_REGISTRATION = (
    "https://api.nuget.org/v3/registration5-semver1/newtonsoft.json/index.json"
)
NUGET_NUSPEC = (
    "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec"
)


async def _no_sleep(_: float) -> None:
    return None


@contextlib.asynccontextmanager
async def open_auditor(transport: httpx.AsyncBaseTransport) -> AsyncIterator[PackageAuditor]:
    async with PackageAuditor(
        config=HttpConfig(attempts=1, backoff_base=0.0),
        transport=transport,
        sleep=_no_sleep,
        now=now_fixed,
    ) as auditor:
        yield auditor


def audit(routes: dict[str, Any], request: PackageRequest) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        async with open_auditor(make_transport(routes)) as auditor:
            return await auditor.audit(request)

    return asyncio.run(run())


def statuses(item: dict[str, Any]) -> dict[str, str]:
    return {source["name"]: source["status"] for source in item["sources"]}


def text(document: str) -> httpx.Response:
    return httpx.Response(200, text=document)


# ---------------------------------------------------------------------------
# crates.io
# ---------------------------------------------------------------------------


def test_cargo_serde_is_safe_and_reports_downloads() -> None:
    item = audit(
        {CRATES_SERDE: load_fixture("crates_serde.json"), OSV: {"vulns": []}},
        PackageRequest("cargo", "serde"),
    )
    assert item["version_resolved"] == "1.0.230"
    assert item["is_latest"] is True
    assert item["verdict"] == "SAFE"
    assert item["score"] >= 78
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "MIT OR Apache-2.0"
    assert item["adoption"]["weekly_downloads"] > 1_000_000
    assert "crates.io" in item["adoption"]["downloads_source"]
    assert item["adoption"]["total_downloads"] > 1_000_000_000
    assert item["registry_url"] == "https://crates.io/crates/serde"
    assert statuses(item)["registry"] == "ok"
    assert statuses(item)["osv"] == "ok"
    json.dumps(item)


def test_cargo_vulnerable_version_is_flagged() -> None:
    item = audit(
        {
            CRATES_TIME: load_fixture("crates_time.json"),
            OSV: load_fixture("osv_cargo_time_0_1_0.json"),
        },
        PackageRequest("cargo", "time", "0.1.0"),
    )
    assert item["version_resolved"] == "0.1.0"
    # the advisories for 0.1.0 are moderate/unknown, so this is CAUTION, not BLOCK
    assert item["verdict"] in {"CAUTION", "BLOCK"}
    assert item["vulnerability_summary"]["total"] >= 1
    assert item["vulnerability_summary"]["recommended_fix_version"] == "0.2.23"
    assert any(reason["code"] == "known_vulnerabilities" for reason in item["reasons"])


def test_cargo_requirement_resolves_to_newest_matching_release() -> None:
    routes = {CRATES_SERDE: load_fixture("crates_serde.json"), OSV: {"vulns": []}}
    caret = audit(dict(routes), PackageRequest("cargo", "serde", "^1.0"))
    assert caret["version_resolved"] == "1.0.230"
    pinned = load_fixture("crates_serde.json")["versions"][-1]["num"]
    exact = audit(dict(routes), PackageRequest("cargo", "serde", pinned))
    assert exact["version_resolved"] == pinned
    assert exact["is_latest"] is False


def test_cargo_missing_crate_blocks() -> None:
    item = audit({}, PackageRequest("cargo", "definitely-not-a-crate-xyz"))
    assert item["verdict"] == "BLOCK"
    assert item["reasons"][0]["code"] == "package_not_found"
    assert item["registry_url"].startswith("https://crates.io/crates/")


# ---------------------------------------------------------------------------
# Go modules
# ---------------------------------------------------------------------------


def go_routes() -> dict[str, Any]:
    return {
        f"{GO_GIN}/@v/list": text(load_text("go_gin_list.txt")),
        f"{GO_GIN}/@latest": load_fixture("go_gin_latest.json"),
        f"{GO_GIN}/@v/v1.9.1.info": load_fixture("go_gin_v1_9_1_info.json"),
        f"{GO_X_TEXT}/@v/list": text(load_text("go_x_text_list.txt")),
        f"{GO_X_TEXT}/@v/v0.3.5.info": load_fixture("go_x_text_v0_3_5_info.json"),
        "https://api.github.com/repos/gin-gonic/gin": load_fixture("github_gin.json"),
        OSV: {"vulns": []},
    }


def test_go_module_audit_uses_proxy_and_repository() -> None:
    item = audit(go_routes(), PackageRequest("go", "github.com/gin-gonic/gin", "v1.9.1"))
    assert item["ecosystem"] == "go"
    assert item["version_resolved"] == "v1.9.1"
    assert item["version_latest"] == "v1.12.0"
    assert item["is_latest"] is False
    assert item["license_category"] == "permissive"  # MIT via the GitHub repo
    assert item["repository_url"] == "https://github.com/gin-gonic/gin"
    assert item["adoption"]["github_stars"] > 10_000
    assert item["verdict"] in {"SAFE", "CAUTION"}
    names = statuses(item)
    assert names["registry"] == "ok"
    assert names["version_info"] == "ok"
    assert "github" in names


def test_go_module_with_advisories_blocks_and_recommends_tagged_fix() -> None:
    routes = go_routes()
    routes[OSV] = load_fixture("osv_go_x_text_0_3_5.json")
    item = audit(routes, PackageRequest("go", "golang.org/x/text", "v0.3.5"))
    assert item["verdict"] == "BLOCK"
    assert item["vulnerability_summary"]["total"] >= 3
    assert item["vulnerability_summary"]["recommended_fix_version"].startswith("v0.4")
    assert item["repository_url"] == "https://github.com/golang/text"


def test_go_unknown_version_is_reported() -> None:
    item = audit(go_routes(), PackageRequest("go", "github.com/gin-gonic/gin", "v9.9.9"))
    assert item["verdict"] == "BLOCK"
    assert item["score"] == 5
    assert item["reasons"][0]["code"] == "version_not_found"


def test_go_module_path_escaping_matches_proxy_spec() -> None:
    assert escape_go_module_path("github.com/BurntSushi/toml") == "github.com/!burnt!sushi/toml"
    assert escape_go_module_path("golang.org/x/text") == "golang.org/x/text"


def test_go_license_falls_back_to_deps_dev() -> None:
    """Without GitHub the Go license comes from deps.dev, never guessed."""
    routes = {
        f"{GO_X_TEXT}/@v/list": text(load_text("go_x_text_list.txt")),
        f"{GO_X_TEXT}/@latest": {"Version": "v0.45.0", "Time": "2026-06-01T00:00:00Z"},
        f"{GO_X_TEXT}/@v/v0.3.5.info": load_fixture("go_x_text_v0_3_5_info.json"),
        "https://api.deps.dev/v3/systems/go/packages/golang.org%2Fx%2Ftext/versions/v0.3.5": {
            "versionKey": {"system": "GO", "name": "golang.org/x/text", "version": "v0.3.5"},
            "licenses": ["BSD-3-Clause"],
        },
        OSV: {"vulns": []},
    }
    item = audit(routes, PackageRequest("go", "golang.org/x/text", "v0.3.5"))
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "BSD-3-Clause"
    assert statuses(item)["deps_dev"] == "ok"
    assert statuses(item)["github"] == "not_found"


@pytest.mark.parametrize(
    ("module", "expected"),
    [
        ("github.com/gin-gonic/gin", "https://github.com/gin-gonic/gin"),
        ("golang.org/x/text", "https://github.com/golang/text"),
        ("gopkg.in/yaml.v3", "https://github.com/go-yaml/yaml"),
        ("example.com/internal/lib", None),
    ],
)
def test_go_repository_url(module: str, expected: str | None) -> None:
    assert go_repository_url(module) == expected


def test_go_module_missing_is_blocked() -> None:
    item = audit({}, PackageRequest("go", "example.com/nothing/here"))
    assert item["verdict"] == "BLOCK"
    assert item["reasons"][0]["code"] == "package_not_found"


# ---------------------------------------------------------------------------
# Maven
# ---------------------------------------------------------------------------


def maven_routes() -> dict[str, Any]:
    return {
        f"{MAVEN_BASE}/log4j-core/maven-metadata.xml": text(
            load_text("maven_log4j_core_metadata.xml")
        ),
        maven_search_url("org.apache.logging.log4j", "log4j-core"): load_fixture(
            "maven_solr_log4j_core.json"
        ),
        maven_pom_url("org.apache.logging.log4j", "log4j-core", "2.14.1"): text(
            load_text("maven_log4j_core_2_14_1.pom")
        ),
        maven_pom_url("org.apache.logging.log4j", "log4j", "2.14.1"): text(
            load_text("maven_log4j_2_14_1.pom")
        ),
        maven_pom_url("org.apache.logging", "logging-parent", "3"): text(
            load_text("maven_logging_parent_3.pom")
        ),
        maven_pom_url("org.apache", "apache", "23"): text(load_text("maven_apache_23.pom")),
        OSV: load_fixture("osv_maven_log4j_core_2_14_1.json"),
    }


def test_maven_log4j_is_blocked_with_license_from_parent_pom() -> None:
    item = audit(
        maven_routes(), PackageRequest("maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    )
    assert item["ecosystem"] == "maven"
    assert item["version_resolved"] == "2.14.1"
    assert item["verdict"] == "BLOCK"
    assert item["vulnerability_summary"]["total"] >= 5
    assert item["vulnerability_summary"]["highest_severity"] == "critical"
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "Apache-2.0"
    assert item["vulnerability_summary"]["fix_available"] is True
    names = statuses(item)
    assert names["registry"] == "ok"
    assert names["pom"] == "ok"
    assert names["pom_parent"] == "ok"
    assert item["registry_url"].startswith("https://central.sonatype.com/artifact/")


def test_maven_metadata_parser_reads_versions_and_release() -> None:
    parsed = parse_maven_metadata(load_text("maven_log4j_core_metadata.xml"))
    assert "2.14.1" in parsed["versions"]
    assert parsed["release"]
    assert parsed["latest"]


def test_maven_version_range_resolution() -> None:
    metadata = PackageMetadata(
        ecosystem="maven",
        name="org.example:thing",
        latest_version="3.1.0",
        versions=["1.0.0", "2.0.0", "2.5.0", "3.0.0", "3.1.0"],
    )
    assert resolve_version(metadata, "[2.0,3.0)").version == "2.5.0"
    assert resolve_version(metadata, "2.0.0").version == "2.0.0"
    assert resolve_version(metadata, "[4.0,5.0)").version is None


def test_maven_missing_artifact_is_blocked() -> None:
    item = audit({}, PackageRequest("maven", "org.example:nothing", "1.0.0"))
    assert item["verdict"] == "BLOCK"
    assert item["reasons"][0]["code"] == "package_not_found"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("scm:git:git://github.com/spring-projects/spring-framework.git", "https://github.com/spring-projects/spring-framework"),
        ("scm:git:https://github.com/a/b", "https://github.com/a/b"),
        ("git@github.com:a/b.git", "https://github.com/a/b"),
        ("https://gitbox.apache.org/repos/asf/logging-log4j2.git", "https://gitbox.apache.org/repos/asf/logging-log4j2"),
        ("not a url", None),
        (None, None),
    ],
)
def test_scm_repository_url(value: str | None, expected: str | None) -> None:
    assert scm_repository_url(value) == expected


def test_pom_metadata_reads_licenses_and_parent() -> None:
    meta = parse_pom_metadata(load_text("maven_log4j_core_2_14_1.pom"))
    assert meta["parent"]["artifact"] == "log4j"
    assert meta["licenses"] == []


# ---------------------------------------------------------------------------
# RubyGems
# ---------------------------------------------------------------------------


def rubygems_routes() -> dict[str, Any]:
    return {
        "https://rubygems.org/api/v1/gems/nokogiri.json": load_fixture("rubygems_nokogiri.json"),
        "https://rubygems.org/api/v1/versions/nokogiri.json": load_fixture(
            "rubygems_nokogiri_versions.json"
        ),
        OSV: load_fixture("osv_rubygems_nokogiri_1_16_0.json"),
    }


def test_rubygems_vulnerable_version_blocks() -> None:
    item = audit(rubygems_routes(), PackageRequest("rubygems", "nokogiri", "1.16.0"))
    assert item["ecosystem"] == "rubygems"
    assert item["version_resolved"] == "1.16.0"
    assert item["verdict"] == "BLOCK"
    assert item["license_category"] == "permissive"
    assert item["license"] == "MIT"
    assert item["vulnerability_summary"]["total"] >= 10
    assert item["adoption"]["total_downloads"] > 1_000_000
    assert item["registry_url"] == "https://rubygems.org/gems/nokogiri"


def test_rubygems_pessimistic_requirement() -> None:
    routes = rubygems_routes()
    routes[OSV] = {"vulns": []}
    item = audit(routes, PackageRequest("rubygems", "nokogiri", "~> 1.18.0"))
    assert item["version_resolved"].startswith("1.18.")


def test_rubygems_missing_gem_blocks() -> None:
    item = audit({}, PackageRequest("rubygems", "not-a-real-gem-xyz"))
    assert item["verdict"] == "BLOCK"
    assert item["reasons"][0]["code"] == "package_not_found"


# ---------------------------------------------------------------------------
# Packagist
# ---------------------------------------------------------------------------


def packagist_routes() -> dict[str, Any]:
    return {
        "https://repo.packagist.org/p2/monolog/monolog.json": load_fixture(
            "packagist_monolog_p2.json"
        ),
        "https://packagist.org/packages/monolog/monolog.json": load_fixture(
            "packagist_monolog.json"
        ),
        "https://api.github.com/repos/Seldaek/monolog": load_fixture("github_gin.json"),
        OSV: {"vulns": []},
    }


def test_packagist_latest_release_is_safe() -> None:
    item = audit(packagist_routes(), PackageRequest("packagist", "monolog/monolog", "3.13.0"))
    assert item["ecosystem"] == "packagist"
    assert item["version_resolved"] == "3.13.0"
    assert item["verdict"] == "SAFE"
    assert item["license"] == "MIT"
    assert item["adoption"]["total_downloads"] > 1_000_000_000
    assert item["adoption"]["weekly_downloads"] > 1_000_000
    assert item["repository_url"] == "https://github.com/Seldaek/monolog"
    assert item["registry_url"] == "https://packagist.org/packages/monolog/monolog"


def test_packagist_caret_and_wildcard_selectors() -> None:
    routes = packagist_routes()
    caret = audit(dict(routes), PackageRequest("packagist", "monolog/monolog", "^3.0"))
    assert caret["version_resolved"].startswith("3.")
    wildcard = audit(dict(routes), PackageRequest("packagist", "monolog/monolog", "2.*"))
    assert wildcard["version_resolved"].startswith("2.")


def test_packagist_abandoned_package_is_deprecated() -> None:
    from src.auditor import parse_packagist_payload

    payload = load_fixture("packagist_monolog_p2.json")
    package = {"package": {**load_fixture("packagist_monolog.json")["package"], "abandoned": "symfony/monolog-bridge"}}
    metadata = parse_packagist_payload("monolog/monolog", payload, package)
    assert metadata.deprecated is not None
    assert "symfony/monolog-bridge" in metadata.deprecated


def test_packagist_missing_package_blocks() -> None:
    item = audit({}, PackageRequest("packagist", "vendor/nothing", "1.0.0"))
    assert item["verdict"] == "BLOCK"
    assert item["reasons"][0]["code"] == "package_not_found"


# ---------------------------------------------------------------------------
# NuGet
# ---------------------------------------------------------------------------


def nuget_routes() -> dict[str, Any]:
    return {
        NUGET_SEARCH: load_fixture("nuget_newtonsoft_search.json"),
        NUGET_REGISTRATION: load_fixture("nuget_newtonsoft_registration.json"),
        NUGET_NUSPEC: text(load_text("nuget_newtonsoft_13_0_3.nuspec")),
        "https://api.github.com/repos/JamesNK/Newtonsoft.Json": load_fixture("github_gin.json"),
        OSV: {"vulns": []},
    }


def test_nuget_package_audit_uses_registration_and_nuspec() -> None:
    item = audit(nuget_routes(), PackageRequest("nuget", "Newtonsoft.Json", "13.0.3"))
    assert item["ecosystem"] == "nuget"
    assert item["name"] == "Newtonsoft.Json"
    assert item["version_resolved"] == "13.0.3"
    assert item["license_category"] == "permissive"
    assert item["license_spdx"] == "MIT"
    assert item["adoption"]["total_downloads"] > 1_000_000_000
    assert item["repository_url"] == "https://github.com/JamesNK/Newtonsoft.Json"
    # 13.0.3 was published more than three years before the audit date
    assert item["verdict"] == "CAUTION"
    assert statuses(item)["nuspec"] == "ok"
    assert item["registry_url"] == "https://www.nuget.org/packages/Newtonsoft.Json"


def test_nuget_bracket_version_selector() -> None:
    routes = nuget_routes()
    item = audit(dict(routes), PackageRequest("nuget", "Newtonsoft.Json", "[12.0.0,13.0.4)"))
    assert item["version_resolved"] == "13.0.3"


def test_nuspec_parser_reads_license_and_repository() -> None:
    info = parse_nuspec(load_text("nuget_newtonsoft_13_0_3.nuspec"))
    assert info["license"] == "MIT"
    assert info["repository"] == "https://github.com/JamesNK/Newtonsoft.Json"


def test_nuget_deprecated_catalog_entry_sets_deprecation() -> None:
    from src.auditor import parse_nuget_payload

    search = load_fixture("nuget_newtonsoft_search.json")
    entries = [
        {
            "version": "13.0.3",
            "published": "2023-03-08T00:00:00Z",
            "licenseExpression": "MIT",
            "deprecation": {
                "reasons": ["Legacy"],
                "alternatePackage": {"id": "Newtonsoft.Json.New", "range": "*"},
            },
        }
    ]
    metadata = parse_nuget_payload("Newtonsoft.Json", search, entries)
    assert metadata.deprecated is not None
    assert "Newtonsoft.Json.New" in metadata.deprecated


def test_nuget_leaf_registration_gives_the_publish_date() -> None:
    """Registration leaves point at their catalog document by URL; the leaf's
    own `published` field is what dates the version."""
    routes = {
        "https://api.nuget.org/v3/registration5-semver1/contoso.widget/1.2.3.json": {
            "@id": "https://api.nuget.org/v3/registration5-semver1/contoso.widget/1.2.3.json",
            "catalogEntry": "https://api.nuget.org/v3/catalog0/data/contoso.widget.1.2.3.json",
            "published": "2026-11-01T00:00:00Z",
            "listed": True,
        }
    }

    async def run():
        async with open_auditor(make_transport(routes)) as auditor:
            metadata = PackageMetadata(
                ecosystem="nuget",
                name="Contoso.Widget",
                latest_version="1.2.3",
                versions=["1.2.3"],
            )
            sources = await auditor._enrich_metadata(metadata, "1.2.3")
            return metadata, sources

    metadata, sources = asyncio.run(run())
    assert metadata.release_times["1.2.3"].year == 2026
    assert metadata.latest_release_at == metadata.release_times["1.2.3"]
    assert sources[0]["name"] == "registry_version"


def test_nuget_missing_package_blocks() -> None:
    item = audit({}, PackageRequest("nuget", "Not.A.Real.Package.Xyz", "1.0.0"))
    assert item["verdict"] == "BLOCK"
    assert item["reasons"][0]["code"] == "package_not_found"


# ---------------------------------------------------------------------------
# shared version/OSV plumbing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "selector", "expected"),
    [
        ("7.0.4", "~> 7.0", True),
        ("8.0.0", "~> 7.0", False),
        ("7.1.0", "~> 7.0.4", False),
        ("7.0.5", "~> 7.0.4", True),
        ("6.4.3", "^6.4", True),
        ("7.0.0", "^6.4", False),
        ("6.5.0", "~6.4", False),
        ("2.14.1", "[2.0,3.0)", True),
        ("3.0.0", "[2.0,3.0)", False),
        ("2.0.0", "[2.0,3.0)", True),
        ("1.5.0", "[1.0,2.0),[3.0]", True),
        ("3.0.0", "[1.0,2.0),[3.0]", True),
        ("2.5.0", "[1.0,2.0),[3.0]", False),
        ("13.0.3", "[13.0.3]", True),
        ("13.0.2", "[13.0.3]", False),
        ("6.4.3", "6.4.*", True),
        ("6.5.0", "6.4.*", False),
        ("6.4.3", ">=6.4 <7", True),
        ("1.0.0", "1.0", True),
        ("1.0.1", "1.0", False),
    ],
)
def test_loose_satisfies(version: str, selector: str, expected: bool) -> None:
    assert loose_satisfies(version, selector) is expected


def test_pick_highest_loose_skips_prereleases() -> None:
    assert pick_highest_loose(["7.0.4", "7.1.0", "8.0.0", "7.2.0-rc1"], "~> 7.0") == "7.1.0"
    assert pick_highest_loose(["13.0.3", "13.0.4", "14.0.0-beta1"], "latest") == "13.0.4"


@pytest.mark.parametrize(
    ("ecosystem", "osv_ecosystem", "package", "ours"),
    [
        ("cargo", "crates.io", "time", "time"),
        ("go", "Go", "golang.org/x/text", "golang.org/x/text"),
        ("maven", "Maven", "org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-core"),
        ("rubygems", "RubyGems", "nokogiri", "nokogiri"),
        ("packagist", "Packagist", "monolog/monolog", "monolog/monolog"),
        ("nuget", "NuGet", "Newtonsoft.Json", "newtonsoft.json"),
    ],
)
def test_osv_ecosystem_spelling_is_mapped(
    ecosystem: str, osv_ecosystem: str, package: str, ours: str
) -> None:
    payload = {
        "vulns": [
            {
                "id": "GHSA-test-0000-0001",
                "summary": "test",
                "affected": [
                    {
                        "package": {"name": package, "ecosystem": osv_ecosystem},
                        "ranges": [{"type": "SEMVER", "events": [{"fixed": "9.9.9"}]}],
                    }
                ],
            }
        ]
    }
    vulnerabilities = parse_osv_vulnerabilities(payload, ecosystem, ours)
    assert len(vulnerabilities) == 1
    assert vulnerabilities[0].fixed_versions == ["9.9.9"]
