"""Record small, offline test fixtures from the real public APIs.

Run once (network required) before the test suite:

    .venv/bin/python scripts/record_fixtures.py

The fixtures keep the fields the auditor reads, so unit tests exercise real
registry shapes without hitting the network.
"""

from __future__ import annotations

import json
import pathlib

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


if __name__ == "__main__":
    main()
