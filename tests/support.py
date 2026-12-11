"""Test helpers: fixture loading and an httpx MockTransport router."""

from __future__ import annotations

import json
import pathlib
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


def load_fixture(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def load_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def now_fixed() -> datetime:
    return datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


def make_transport(
    routes: Mapping[str, Any],
    *,
    timeout_urls: tuple[str, ...] = (),
    errors: Mapping[str, Exception] | None = None,
    calls: list[str] | None = None,
) -> httpx.MockTransport:
    """Route exact URLs to status/json payloads.

    ``routes`` maps URL -> payload dict, or (status, payload) tuple, or an
    ``httpx.Response``. URLs listed in ``timeout_urls`` raise a connect timeout.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if calls is not None:
            calls.append(f"{request.method} {url}")
        if url in timeout_urls:
            raise httpx.ConnectTimeout("simulated connect timeout", request=request)
        if errors and url in errors:
            raise errors[url]
        entry = routes.get(url)
        if entry is None:
            return httpx.Response(404, json={"error": "not found"})
        if isinstance(entry, httpx.Response):
            return entry
        if isinstance(entry, tuple):
            status, payload = entry
            return httpx.Response(status, json=payload)
        return httpx.Response(200, json=entry)

    return httpx.MockTransport(handler)


def pypi_payload(
    *,
    name: str = "demo-pkg",
    version: str = "1.0.0",
    license_text: str | None = "MIT",
    classifiers: list[str] | None = None,
    first_release_days_ago: int = 900,
    versions: Mapping[str, int] | None = None,
    summary: str = "Demo package",
    project_urls: Mapping[str, str] | None = None,
    yanked: bool = False,
) -> dict[str, Any]:
    """Build a PyPI JSON payload with controlled release history."""
    base = now_fixed()
    release_map = versions or {version: first_release_days_ago}
    releases: dict[str, Any] = {}
    for release_version, days_ago in release_map.items():
        stamp = (base - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
        releases[release_version] = [
            {
                "filename": f"{name}-{release_version}.tar.gz",
                "upload_time_iso_8601": stamp,
                "yanked": yanked and release_version == version,
            }
        ]
    return {
        "info": {
            "name": name,
            "version": version,
            "license": license_text,
            "license_expression": None,
            "classifiers": classifiers or [],
            "summary": summary,
            "home_page": None,
            "project_urls": dict(project_urls or {}),
        },
        "releases": releases,
    }


def npm_payload(
    *,
    name: str = "demo-pkg",
    version: str = "1.0.0",
    license_text: str | None = "MIT",
    versions: Mapping[str, int] | None = None,
    created_days_ago: int = 900,
    repository: str | None = "https://github.com/example/demo-pkg",
    deprecated: str | None = None,
) -> dict[str, Any]:
    base = now_fixed()
    release_map = versions or {version: created_days_ago}
    time_map: dict[str, Any] = {
        "created": (base - timedelta(days=created_days_ago)).isoformat().replace("+00:00", "Z"),
        "modified": (base - timedelta(days=1)).isoformat().replace("+00:00", "Z"),
    }
    version_docs: dict[str, Any] = {}
    for release_version, days_ago in release_map.items():
        time_map[release_version] = (base - timedelta(days=days_ago)).isoformat().replace("+00:00", "Z")
        version_docs[release_version] = {
            "version": release_version,
            "license": license_text,
            "deprecated": deprecated,
            "repository": {"type": "git", "url": repository} if repository else None,
        }
    return {
        "name": name,
        "description": "Demo npm package",
        "dist-tags": {"latest": version},
        "time": time_map,
        "versions": version_docs,
        "repository": {"type": "git", "url": repository} if repository else None,
        "homepage": "https://example.com",
    }
