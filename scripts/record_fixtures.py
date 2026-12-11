"""Record small, offline test fixtures from the real public APIs.

Run once (network required) before the test suite:

    .venv/bin/python scripts/record_fixtures.py

The fixtures keep the fields the auditor reads, so unit tests exercise real
registry shapes without hitting the network.
"""

from __future__ import annotations

import json
import pathlib
import time

import httpx

FIXTURES = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures"
TIMEOUT = httpx.Timeout(30.0, connect=10.0)


def get_json(client: httpx.Client, method: str, url: str, body: dict | None = None) -> dict:
    response = client.request(method, url, json=body)
    response.raise_for_status()
    return response.json()


def trim_pypi(payload: dict) -> dict:
    info = payload.get("info") or {}
    keep = (
        "name", "version", "license", "license_expression", "classifiers",
        "summary", "home_page", "project_urls", "author", "requires_python",
    )
    releases = {}
    for version, files in (payload.get("releases") or {}).items():
        releases[version] = [
            {
                "filename": file.get("filename"),
                "upload_time_iso_8601": file.get("upload_time_iso_8601"),
                "yanked": bool(file.get("yanked")),
            }
            for file in files or []
        ]
    return {"info": {key: info.get(key) for key in keep}, "releases": releases}


def trim_npm(payload: dict) -> dict:
    versions = {}
    for version, document in (payload.get("versions") or {}).items():
        if not isinstance(document, dict):
            continue
        versions[version] = {
            "version": document.get("version"),
            "license": document.get("license"),
            "deprecated": document.get("deprecated"),
            "repository": document.get("repository"),
        }
    return {
        "name": payload.get("name"),
        "description": payload.get("description"),
        "dist-tags": payload.get("dist-tags"),
        "time": payload.get("time"),
        "versions": versions,
        "repository": payload.get("repository"),
        "homepage": payload.get("homepage"),
    }


def trim_osv(payload: dict) -> dict:
    vulns = []
    for vuln in payload.get("vulns") or []:
        affected = []
        for entry in vuln.get("affected") or []:
            affected.append(
                {
                    "package": entry.get("package"),
                    "ranges": [
                        {"type": rng.get("type"), "events": rng.get("events")}
                        for rng in entry.get("ranges") or []
                    ],
                }
            )
        vulns.append(
            {
                "id": vuln.get("id"),
                "aliases": vuln.get("aliases"),
                "summary": vuln.get("summary"),
                "severity": vuln.get("severity"),
                "database_specific": vuln.get("database_specific"),
                "affected": affected,
                "references": (vuln.get("references") or [])[:2],
                "published": vuln.get("published"),
            }
        )
    return {"vulns": vulns}


def trim_github(payload: dict) -> dict:
    keep = (
        "full_name", "stargazers_count", "forks_count", "open_issues_count",
        "archived", "disabled", "pushed_at", "created_at", "default_branch",
        "license", "html_url", "description",
    )
    return {key: payload.get(key) for key in keep}


def trim_crates(payload: dict, keep_versions: int = 40) -> dict:
    crate = payload.get("crate") or {}
    keep = (
        "name", "max_version", "max_stable_version", "newest_version", "default_version",
        "downloads", "recent_downloads", "num_versions", "repository", "homepage",
        "description", "created_at", "updated_at", "yanked",
    )
    versions = []
    for entry in (payload.get("versions") or [])[:keep_versions]:
        versions.append(
            {
                "num": entry.get("num"),
                "yanked": entry.get("yanked"),
                "license": entry.get("license"),
                "created_at": entry.get("created_at"),
                "downloads": entry.get("downloads"),
            }
        )
    return {"crate": {key: crate.get(key) for key in keep}, "versions": versions}


def trim_rubygems_versions(payload: list, keep: int = 60, pinned: set[str] | None = None) -> list:
    """Keep the newest ``keep`` ruby-platform releases plus a few pinned ones."""
    pinned = pinned or set()
    out: list[dict] = []
    seen: set[str] = set()
    for entry in payload:
        number = entry.get("number")
        is_pinned = number in pinned and number not in seen
        is_newest = (
            len(out) < keep and number not in seen and entry.get("platform") == "ruby"
        )
        if is_pinned or is_newest:
            out.append(entry)
            seen.add(number)
    return [
        {
            "number": entry.get("number"),
            "platform": entry.get("platform"),
            "created_at": entry.get("created_at"),
            "licenses": entry.get("licenses"),
            "prerelease": entry.get("prerelease"),
            "downloads_count": entry.get("downloads_count"),
        }
        for entry in out
    ]


def trim_rubygems_gem(payload: dict) -> dict:
    keep = (
        "name", "version", "downloads", "version_downloads", "licenses",
        "source_code_uri", "homepage_uri", "info", "metadata", "created_at",
    )
    return {key: payload.get(key) for key in keep}


def trim_packagist_p2(payload: dict, keep: int = 30, pinned: set[str] | None = None) -> dict:
    pinned = pinned or set()
    packages = {}
    for name, entries in (payload.get("packages") or {}).items():
        trimmed = []
        seen: set[str] = set()
        for entry in entries:
            version = entry.get("version")
            if version in pinned and version not in seen:
                pass
            elif len(trimmed) >= keep or version in seen:
                continue
            seen.add(version)
            trimmed.append(
                {
                    "name": entry.get("name"),
                    "version": entry.get("version"),
                    "version_normalized": entry.get("version_normalized"),
                    "license": entry.get("license"),
                    "time": entry.get("time"),
                    "source": {"url": (entry.get("source") or {}).get("url")},
                }
            )
        packages[name] = trimmed
    return {"minified": payload.get("minified"), "packages": packages}


def trim_packagist_package(payload: dict) -> dict:
    package = payload.get("package") or {}
    keep = (
        "name", "description", "time", "downloads", "github_stars", "favers",
        "repository", "abandoned",
    )
    return {"package": {key: package.get(key) for key in keep}}


def trim_nuget_search(payload: dict) -> dict:
    data = payload.get("data") or []
    item = data[0] if data else {}
    keep = (
        "id", "version", "description", "projectUrl", "totalDownloads", "verified",
    )
    versions = [
        {"version": entry.get("version"), "downloads": entry.get("downloads")}
        for entry in (item.get("versions") or [])[:20]
    ]
    trimmed = {key: item.get(key) for key in keep}
    trimmed["versions"] = versions
    return {"totalHits": payload.get("totalHits"), "data": [trimmed]}


def trim_nuget_registration(payload: dict) -> dict:
    items = []
    for page in (payload.get("items") or [])[:6]:
        entries = []
        for entry in (page.get("items") or [])[-12:]:
            catalog = entry.get("catalogEntry") or {}
            entries.append(
                {
                    "catalogEntry": {
                        "version": catalog.get("version"),
                        "published": catalog.get("published"),
                        "licenseExpression": catalog.get("licenseExpression"),
                        "licenseUrl": catalog.get("licenseUrl"),
                        "listed": catalog.get("listed"),
                        "deprecation": catalog.get("deprecation"),
                        "projectUrl": catalog.get("projectUrl"),
                        "description": catalog.get("description"),
                    }
                }
            )
        page_copy = {key: page.get(key) for key in ("@id", "count", "lower", "upper")}
        if entries:
            page_copy["items"] = entries
        items.append(page_copy)
    return {"count": payload.get("count"), "items": items}


def write_text(name: str, text: str) -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    path = FIXTURES / name
    path.write_text(text, encoding="utf-8")
    print(f"{path.name}: {path.stat().st_size / 1024:.1f} KB")


def write(name: str, data: dict) -> None:
    FIXTURES.mkdir(parents=True, exist_ok=True)
    path = FIXTURES / name
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    print(f"{path.name}: {path.stat().st_size / 1024:.1f} KB")


def main() -> None:
    with httpx.Client(timeout=TIMEOUT, headers={"User-Agent": "fixture-recorder"}) as client:
        pypi_requests = trim_pypi(get_json(client, "GET", "https://pypi.org/pypi/requests/json"))
        npm_express = trim_npm(get_json(client, "GET", "https://registry.npmjs.org/express"))
        write("pypi_requests.json", pypi_requests)
        write(
            "pypi_urllib3.json",
            trim_pypi(get_json(client, "GET", "https://pypi.org/pypi/urllib3/json")),
        )
        write("npm_express.json", npm_express)
        write(
            "osv_urllib3_1_26_4.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {"package": {"name": "urllib3", "ecosystem": "PyPI"}, "version": "1.26.4"},
                )
            ),
        )
        write(
            "osv_requests.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {
                        "package": {"name": "requests", "ecosystem": "PyPI"},
                        "version": pypi_requests["info"]["version"],
                    },
                )
            ),
        )
        write(
            "osv_npm_express.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {
                        "package": {"name": "express", "ecosystem": "npm"},
                        "version": npm_express["dist-tags"]["latest"],
                    },
                )
            ),
        )
        write(
            "npm_downloads_express.json",
            get_json(client, "GET", "https://api.npmjs.org/downloads/point/last-week/express"),
        )
        write(
            "pypistats_requests.json",
            get_json(client, "GET", "https://pypistats.org/api/packages/requests/recent"),
        )
        write(
            "github_psf_requests.json",
            trim_github(get_json(client, "GET", "https://api.github.com/repos/psf/requests")),
        )
        write(
            "github_gin.json",
            trim_github(get_json(client, "GET", "https://api.github.com/repos/gin-gonic/gin")),
        )

        # crates.io ---------------------------------------------------------
        crates = httpx.Client(
            timeout=TIMEOUT,
            headers={
                "User-Agent": "apify-package-auditor/0.2 "
                "(+https://apify.com/roselike_nicotiana/apify-package-auditor; fixture recorder)"
            },
        )
        with crates:
            write(
                "crates_serde.json",
                trim_crates(get_json(crates, "GET", "https://crates.io/api/v1/crates/serde")),
            )
            write(
                "crates_time.json",
                trim_crates(get_json(crates, "GET", "https://crates.io/api/v1/crates/time"), keep_versions=300),
            )
            time.sleep(1.1)
        write(
            "osv_cargo_time_0_1_0.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {"package": {"name": "time", "ecosystem": "crates.io"}, "version": "0.1.0"},
                )
            ),
        )

        # Go module proxy ---------------------------------------------------
        write_text(
            "go_gin_list.txt",
            client.get("https://proxy.golang.org/github.com/gin-gonic/gin/@v/list").text,
        )
        write(
            "go_gin_latest.json",
            get_json(client, "GET", "https://proxy.golang.org/github.com/gin-gonic/gin/@latest"),
        )
        write(
            "go_gin_v1_9_1_info.json",
            get_json(
                client, "GET", "https://proxy.golang.org/github.com/gin-gonic/gin/@v/v1.9.1.info"
            ),
        )
        write(
            "osv_go_x_text_0_3_5.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {
                        "package": {"name": "golang.org/x/text", "ecosystem": "Go"},
                        "version": "0.3.5",
                    },
                )
            ),
        )
        write_text(
            "go_x_text_list.txt",
            client.get("https://proxy.golang.org/golang.org/x/text/@v/list").text,
        )
        write(
            "go_x_text_v0_3_5_info.json",
            get_json(
                client, "GET", "https://proxy.golang.org/golang.org/x/text/@v/v0.3.5.info"
            ),
        )

        # Maven Central -----------------------------------------------------
        write_text(
            "maven_log4j_core_metadata.xml",
            client.get(
                "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml"
            ).text,
        )
        write_text(
            "maven_log4j_core_2_14_1.pom",
            client.get(
                "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom"
            ).text,
        )
        write_text(
            "maven_log4j_2_14_1.pom",
            client.get(
                "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j/2.14.1/log4j-2.14.1.pom"
            ).text,
        )
        write_text(
            "maven_logging_parent_3.pom",
            client.get(
                "https://repo1.maven.org/maven2/org/apache/logging/logging-parent/3/logging-parent-3.pom"
            ).text,
        )
        write(
            "maven_solr_log4j_core.json",
            get_json(
                client,
                "GET",
                "https://search.maven.org/solrsearch/select?q=g:org.apache.logging.log4j%20AND%20a:log4j-core&rows=1&wt=json",
            ),
        )
        write(
            "osv_maven_log4j_core_2_14_1.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {
                        "package": {
                            "name": "org.apache.logging.log4j:log4j-core",
                            "ecosystem": "Maven",
                        },
                        "version": "2.14.1",
                    },
                )
            ),
        )

        # RubyGems ----------------------------------------------------------
        nokogiri_versions = get_json(
            client, "GET", "https://rubygems.org/api/v1/versions/nokogiri.json"
        )
        write("rubygems_nokogiri.json", trim_rubygems_gem(get_json(client, "GET", "https://rubygems.org/api/v1/gems/nokogiri.json")))
        write(
            "rubygems_nokogiri_versions.json",
            trim_rubygems_versions(
                nokogiri_versions, keep=60, pinned={"1.16.0", "1.15.0", "1.13.10", "1.18.0"}
            ),
        )
        write(
            "osv_rubygems_nokogiri_1_16_0.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {"package": {"name": "nokogiri", "ecosystem": "RubyGems"}, "version": "1.16.0"},
                )
            ),
        )

        # Packagist ---------------------------------------------------------
        write(
            "packagist_monolog_p2.json",
            trim_packagist_p2(
                get_json(client, "GET", "https://repo.packagist.org/p2/monolog/monolog.json"),
                keep=30,
                pinned={"1.0.0", "1.0.1", "2.0.0"},
            ),
        )
        write(
            "packagist_monolog.json",
            trim_packagist_package(
                get_json(client, "GET", "https://packagist.org/packages/monolog/monolog.json")
            ),
        )

        # NuGet -------------------------------------------------------------
        write(
            "nuget_newtonsoft_search.json",
            trim_nuget_search(
                get_json(
                    client,
                    "GET",
                    "https://azuresearch-usnc.nuget.org/query?q=packageid:newtonsoft.json&prerelease=true&semVerLevel=2.0.0&take=1",
                )
            ),
        )
        write(
            "nuget_newtonsoft_registration.json",
            trim_nuget_registration(
                get_json(
                    client,
                    "GET",
                    "https://api.nuget.org/v3/registration5-semver1/newtonsoft.json/index.json",
                )
            ),
        )
        write_text(
            "nuget_newtonsoft_13_0_3.nuspec",
            client.get(
                "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.nuspec"
            ).text,
        )
        write(
            "osv_nuget_newtonsoft_13_0_3.json",
            trim_osv(
                get_json(
                    client,
                    "POST",
                    "https://api.osv.dev/v1/query",
                    {"package": {"name": "Newtonsoft.Json", "ecosystem": "NuGet"}, "version": "13.0.3"},
                )
            ),
        )


if __name__ == "__main__":
    main()
