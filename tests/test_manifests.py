"""Offline tests for every supported dependency manifest parser.

No network: each parser is fed a realistic document (and, for a few cases, a
real file recorded from a public repository) and the resulting dependency list
is checked for names, version selectors, scopes and skip reasons.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
from support import make_transport, now_fixed

from src.auditor import (
    HttpConfig,
    PackageAuditor,
    PackageRequest,
    detect_manifest_format,
    is_safe_manifest_url,
    merge_package_sources,
    normalize_manifest_url,
    parse_manifest_text,
)

PACKAGE_JSON = """{
  "name": "demo",
  "dependencies": {"react": "^18.2.0", "@scope/pkg": "1.2.3", "aliased": "npm:real-pkg@^2.0.0",
                   "from-git": "git+https://github.com/a/b.git", "workspace-dep": "workspace:*"},
  "devDependencies": {"jest": "^29.0.0"},
  "optionalDependencies": {"fsevents": "^2.3.3"},
  "peerDependencies": {"react-dom": "^18.0.0"}
}"""

PACKAGE_LOCK_V3 = """{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "demo"},
    "node_modules/react": {"version": "18.2.0"},
    "node_modules/a/node_modules/lodash": {"version": "4.17.21", "dev": true},
    "node_modules/fsevents": {"version": "2.3.3", "optional": true},
    "node_modules/linked": {"link": true}
  }
}"""

PACKAGE_LOCK_V1 = """{
  "name": "demo",
  "lockfileVersion": 1,
  "dependencies": {
    "express": {"version": "4.18.2", "dependencies": {"cookie": {"version": "0.5.0"}}},
    "jest": {"version": "29.0.0", "dev": true}
  }
}"""

REQUIREMENTS = """# runtime deps
requests==2.31.0
urllib3>=1.26,<2  # pinned range
django[argon2]>=4.2 ; python_version > "3.8"
flask \\
    ==3.0.1
-r other.txt
--index-url https://example.com/simple
editable @ https://example.com/editable-1.0.tar.gz
"""

PYPROJECT = """[project]
name = "demo"
dependencies = ["requests>=2.30", "httpx[http2]==0.27.0", "click; python_version > '3.9'"]

[project.optional-dependencies]
dev = ["pytest>=8"]
aws = ["boto3>=1.34"]

[tool.poetry.dependencies]
python = "^3.11"
flask = "^3.0"
local-thing = { path = "../local" }

[tool.poetry.group.test.dependencies]
coverage = "^7.0"
"""

CARGO = """[package]
name = "demo"

[dependencies]
serde = "1.0"
tokio = { version = "1.35", features = ["full"] }
libc = "0.2"
local-thing = { path = "../local" }
renamed = { package = "serde_json", version = "1.0" }

[dev-dependencies]
criterion = "0.5"

[target.'cfg(unix)'.dependencies]
nix = "0.27"

[workspace.dependencies]
anyhow = "1.0"
"""

GO_MOD = """module example.com/demo

go 1.22

require (
\tgithub.com/gin-gonic/gin v1.9.1
\tgolang.org/x/text v0.3.5 // indirect
)

require github.com/spf13/cobra v1.8.0

replace github.com/foo/bar => ../bar
"""

POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>managed-by-bom</artifactId>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>bom</artifactId>
      <version>1.0.0</version>
      <type>pom</type>
    </dependency>
    <dependency>
      <groupId>org.projectlombok</groupId>
      <artifactId>lombok</artifactId>
      <version>1.18.30</version>
      <optional>true</optional>
    </dependency>
  </dependencies>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.example</groupId>
        <artifactId>managed-by-bom</artifactId>
        <version>9.9.9</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
"""

GEMFILE = """source "https://rubygems.org"
ruby "3.2.2"

gem "rails", "~> 7.0"
gem "puma", ">= 5.0", "< 7"
gem "pg", require: false
gem "from_git", git: "https://github.com/a/b.git"
gem "local_thing", path: "../local"
gem "rspec", group: :test

group :development, :test do
  gem "factory_bot_rails"
end
"""

COMPOSER = """{
  "require": {
    "php": ">=8.1",
    "ext-json": "*",
    "symfony/http-kernel": "^6.4",
    "monolog/monolog": "3.*"
  },
  "require-dev": {
    "phpunit/phpunit": "^10.0",
    "vendor/branch": "dev-main"
  }
}"""

SAMPLES = {
    "package.json": PACKAGE_JSON,
    "package-lock.json": PACKAGE_LOCK_V3,
    "requirements.txt": REQUIREMENTS,
    "pyproject.toml": PYPROJECT,
    "Cargo.toml": CARGO,
    "go.mod": GO_MOD,
    "pom.xml": POM,
    "Gemfile": GEMFILE,
    "composer.json": COMPOSER,
}


def deps(text: str, fmt: str = "auto", include_dev: bool = True):
    result = parse_manifest_text(text, fmt, include_dev)
    assert result.error is None, result.error
    return result


def by_name(result) -> dict[str, Any]:
    return {dependency.name: dependency for dependency in result.dependencies}


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fmt", list(SAMPLES))
def test_detection_from_content(fmt: str) -> None:
    assert detect_manifest_format(SAMPLES[fmt]) == fmt


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ('[package]\nname = "x"\n', "Cargo.toml"),
        ('[workspace]\nmembers = ["a"]\n', "Cargo.toml"),
        ('[build-system]\nrequires = ["setuptools"]\n', "pyproject.toml"),
        ('[tool.poetry]\nname = "x"\n', "pyproject.toml"),
        ('[project]\nname = "x"\n', "pyproject.toml"),
        ('{"require-dev": {"a/b": "^1.0"}}', "composer.json"),
        ('{"name": "app", "scripts": {}}', "package.json"),
        ('{"lockfileVersion": 2, "dependencies": {}}', "package-lock.json"),
        ('module example.com/x\n\ngo 1.22\n', "go.mod"),
        ('<?xml version="1.0"?><project></project>', "pom.xml"),
        ('source "https://rubygems.org"\n', "Gemfile"),
        ('requests==2.31.0\n', "requirements.txt"),
    ],
)
def test_detection_edge_cases(document: str, expected: str) -> None:
    assert detect_manifest_format(document) == expected


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("https://raw.githubusercontent.com/o/r/main/package.json", "package.json"),
        ("https://raw.githubusercontent.com/o/r/main/package-lock.json", "package-lock.json"),
        ("https://example.com/repo/requirements-dev.txt", "requirements.txt"),
        ("https://example.com/repo/pyproject.toml", "pyproject.toml"),
        ("https://example.com/repo/Cargo.toml", "Cargo.toml"),
        ("https://example.com/repo/go.mod", "go.mod"),
        ("https://example.com/repo/pom.xml", "pom.xml"),
        ("https://example.com/repo/Gemfile", "Gemfile"),
        ("https://example.com/repo/composer.json", "composer.json"),
        ("https://example.com/repo/Cargo.lock", None),
    ],
)
def test_detection_from_filename(filename: str, expected: str | None) -> None:
    assert detect_manifest_format("", filename=filename) == expected


def test_explicit_format_overrides_detection() -> None:
    result = parse_manifest_text('{"require": {"a/b": "1.0"}}', "composer.json")
    assert result.format == "composer.json"
    assert result.dependencies[0].name == "a/b"


def test_unsupported_format_is_reported() -> None:
    result = parse_manifest_text("x", "pipfile")
    assert result.error is not None
    assert "unsupported manifest_format" in result.error


def test_empty_manifest_is_reported() -> None:
    result = parse_manifest_text("   ")
    assert result.error == "the manifest is empty"


def test_broken_document_is_reported() -> None:
    result = parse_manifest_text("{ not json", "package.json")
    assert result.error is not None
    assert result.dependencies == []


# ---------------------------------------------------------------------------
# package.json / lock
# ---------------------------------------------------------------------------


def test_package_json_sections_and_skips() -> None:
    result = deps(PACKAGE_JSON)
    found = by_name(result)
    assert found["react"].version == "^18.2.0"
    assert found["@scope/pkg"].version == "1.2.3"
    assert found["real-pkg"].version == "^2.0.0"
    assert found["jest"].scope == "dev"
    assert found["fsevents"].scope == "optional"
    assert found["react-dom"].scope == "peer"
    skipped = {entry["entry"].split("@")[0] for entry in result.skipped}
    assert {"from-git", "workspace-dep"} <= skipped


def test_package_json_can_drop_dev_dependencies() -> None:
    result = deps(PACKAGE_JSON, include_dev=False)
    assert "jest" not in by_name(result)


def test_package_lock_v3_uses_installed_versions() -> None:
    found = by_name(deps(PACKAGE_LOCK_V3))
    assert found["react"].version == "18.2.0"
    assert found["lodash"].version == "4.17.21"
    assert found["lodash"].scope == "dev"
    assert found["fsevents"].scope == "optional"
    assert "linked" not in found


def test_package_lock_v1_walks_nested_dependencies() -> None:
    found = by_name(deps(PACKAGE_LOCK_V1))
    assert found["express"].version == "4.18.2"
    assert found["cookie"].version == "0.5.0"
    assert found["jest"].scope == "dev"
    assert "jest" not in by_name(deps(PACKAGE_LOCK_V1, include_dev=False))


# ---------------------------------------------------------------------------
# requirements.txt / pyproject.toml
# ---------------------------------------------------------------------------


def test_requirements_handles_pins_ranges_markers_and_options() -> None:
    result = deps(REQUIREMENTS)
    found = by_name(result)
    assert found["requests"].version == "2.31.0"
    assert found["urllib3"].version == ">=1.26,<2"
    assert found["django"].version == ">=4.2"
    assert found["flask"].version == "3.0.1"
    assert "editable" in found and found["editable"].version is None
    assert all(dependency.ecosystem == "pypi" for dependency in result.dependencies)
    assert any("-r" in entry["entry"] for entry in result.skipped)
    assert any("--index-url" in entry["entry"] for entry in result.skipped)


def test_pyproject_pep621_and_poetry() -> None:
    result = deps(PYPROJECT)
    found = by_name(result)
    assert found["requests"].version == ">=2.30"
    assert found["httpx"].version == "0.27.0"
    assert found["click"].version is None
    assert found["flask"].version == ">=3.0,<4.0.0"
    assert found["pytest"].scope == "optional"
    assert found["boto3"].scope == "optional"
    assert found["coverage"].scope == "dev"
    assert "python" not in found
    assert any("local-thing" in entry["entry"] for entry in result.skipped)


def test_pyproject_drops_dev_extras_and_groups_when_asked() -> None:
    found = by_name(deps(PYPROJECT, include_dev=False))
    assert "pytest" not in found
    assert "coverage" not in found
    assert "boto3" in found  # the "aws" extra is not a dev group


# ---------------------------------------------------------------------------
# Cargo.toml / go.mod
# ---------------------------------------------------------------------------


def test_cargo_versions_scopes_and_renames() -> None:
    result = deps(CARGO)
    found = by_name(result)
    assert found["serde"].version == "^1.0"
    assert found["tokio"].version == "^1.35"
    assert found["criterion"].scope == "dev"
    assert found["nix"].version == "^0.27"
    assert found["serde_json"].name == "serde_json"
    assert found["serde_json"].version == "^1.0"
    assert "local-thing" not in found
    assert "anyhow" not in found  # [workspace.dependencies] only defines versions


def test_cargo_dev_dependencies_can_be_dropped() -> None:
    assert "criterion" not in by_name(deps(CARGO, include_dev=False))


def test_go_mod_require_block_indirect_and_single_line() -> None:
    result = deps(GO_MOD)
    found = by_name(result)
    assert found["github.com/gin-gonic/gin"].version == "v1.9.1"
    assert found["golang.org/x/text"].scope == "indirect"
    assert found["github.com/spf13/cobra"].version == "v1.8.0"
    assert all(dependency.ecosystem == "go" for dependency in result.dependencies)


# ---------------------------------------------------------------------------
# pom.xml / Gemfile / composer.json
# ---------------------------------------------------------------------------


def test_pom_properties_scopes_and_skips() -> None:
    result = deps(POM)
    found = {f"{dependency.name}": dependency for dependency in result.dependencies}
    assert found["org.apache.logging.log4j:log4j-core"].version == "2.14.1"
    assert found["junit:junit"].scope == "dev"
    assert found["org.projectlombok:lombok"].scope == "optional"
    assert "com.example:managed-by-bom" not in found
    assert "com.example:bom" not in found
    reasons = " ".join(entry["reason"] for entry in result.skipped)
    assert "managed by a parent POM" in reasons
    assert "POM/BOM import" in reasons
    assert "junit:junit" not in by_name(deps(POM, include_dev=False))


def test_gemfile_groups_inline_options_and_git_skips() -> None:
    result = deps(GEMFILE)
    found = by_name(result)
    assert found["rails"].version == "~> 7.0"
    assert found["puma"].version == ">= 5.0, < 7"
    assert found["pg"].version is None
    assert found["rspec"].scope == "dev"
    assert found["factory_bot_rails"].scope == "dev"
    assert "from_git" not in found
    assert "local_thing" not in found
    assert "from_git" not in by_name(deps(GEMFILE, include_dev=False))


def test_composer_platform_requirements_are_skipped() -> None:
    result = deps(COMPOSER)
    found = by_name(result)
    assert found["symfony/http-kernel"].version == "^6.4"
    assert found["monolog/monolog"].version == "3.*"
    assert found["phpunit/phpunit"].scope == "dev"
    skipped = " ".join(entry["entry"] for entry in result.skipped)
    assert "php" in skipped and "ext-json" in skipped and "vendor/branch" in skipped
    assert "phpunit/phpunit" not in by_name(deps(COMPOSER, include_dev=False))


# ---------------------------------------------------------------------------
# merging, URL handling and the actor path
# ---------------------------------------------------------------------------


def test_merge_dedupes_across_packages_and_manifest() -> None:
    manifest = deps('{"dependencies": {"express": "^5.0.0", "lodash": "^4"}}')
    requests, invalid, warnings, manifests = merge_package_sources(
        ["npm:express@^5.0.0", "npm:left-pad"], "pypi", [manifest]
    )
    assert invalid == []
    assert len(manifests) == 1
    keys = [request.key for request in requests]
    assert keys.count("npm:express@^5.0.0") == 1
    assert any("duplicate dependency skipped" in warning for warning in warnings)
    express = next(request for request in requests if request.name == "express")
    lodash = next(request for request in requests if request.name == "lodash")
    # the explicit entry wins; the manifest copy is dropped with a warning
    assert express.origin is None
    assert lodash.origin == "manifest_text"


def test_merge_caps_the_total_at_the_documented_limit() -> None:
    entries = [f"pypi:pkg-{index}" for index in range(250)]
    manifest = deps('{"dependencies": {"lodash": "^4"}}')  # npm, does not collide
    requests, _, warnings, _ = merge_package_sources(entries, "pypi", [manifest])
    assert len(requests) == 200
    assert any("first 200" in warning for warning in warnings)

    small = [f"pypi:pkg-{index}" for index in range(10)]
    requests, _, warnings, _ = merge_package_sources(small, "pypi", [manifest])
    assert len(requests) == 11
    assert not any("first 200" in warning for warning in warnings)


def test_manifest_dependencies_carry_scope_and_origin() -> None:
    requests, _, _, _ = merge_package_sources([], "pypi", [deps(CARGO)])
    tokio = next(request for request in requests if request.name == "tokio")
    assert tokio.scope == "runtime"
    assert tokio.origin == "manifest_text"
    assert tokio.ecosystem == "cargo"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://github.com/o/r/blob/main/package.json",
            "https://raw.githubusercontent.com/o/r/main/package.json",
        ),
        (
            "https://gitlab.com/o/r/-/blob/main/requirements.txt",
            "https://gitlab.com/o/r/-/raw/main/requirements.txt",
        ),
        ("https://example.com/package.json", "https://example.com/package.json"),
    ],
)
def test_manifest_url_rewrites_blob_pages(url: str, expected: str) -> None:
    assert normalize_manifest_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/package.json",
        "file:///etc/passwd",
        "http://localhost/package.json",
        "http://127.0.0.1/package.json",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/package.json",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[::1]/package.json",
    ],
)
def test_unsafe_manifest_urls_are_refused(url: str) -> None:
    safe, _ = is_safe_manifest_url(url)
    assert safe is False


def test_safe_manifest_urls_pass() -> None:
    assert is_safe_manifest_url("https://raw.githubusercontent.com/o/r/main/package.json")[0]
    assert is_safe_manifest_url("https://example.com/x/Cargo.toml")[0]


def test_fetch_manifest_follows_github_blob_and_parses() -> None:
    routes = {
        "https://raw.githubusercontent.com/o/r/main/requirements.txt": "requests==2.31.0\n",
    }
    transport = make_transport({})

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url in routes:
            return httpx.Response(200, text=routes[url])
        return httpx.Response(404, json={"error": "not found"})

    transport = httpx.MockTransport(handler)

    async def run():
        async with PackageAuditor(
            config=HttpConfig(attempts=1, backoff_base=0.0),
            transport=transport,
            now=now_fixed,
        ) as auditor:
            return await auditor.fetch_manifest(
                "https://github.com/o/r/blob/main/requirements.txt"
            )

    result = asyncio.run(run())
    assert result.error is None
    assert result.format == "requirements.txt"
    assert result.url == "https://raw.githubusercontent.com/o/r/main/requirements.txt"
    assert result.requested_url == "https://github.com/o/r/blob/main/requirements.txt"
    assert result.dependencies[0].name == "requests"


def test_fetch_manifest_reports_refused_url() -> None:
    async def run():
        async with PackageAuditor(
            config=HttpConfig(attempts=1, backoff_base=0.0),
            transport=make_transport({}),
            now=now_fixed,
        ) as auditor:
            return await auditor.fetch_manifest("http://169.254.169.254/latest/package.json")

    result = asyncio.run(run())
    assert result.error is not None
    assert "refused to fetch" in result.error


def test_manifest_to_summary_is_json_serialisable() -> None:
    import json

    summary = deps(POM).to_summary()
    json.dumps(summary)
    assert summary["packages_read"] == 3
    assert summary["pscopes"]["dev"] == 1
    assert summary["skipped_count"] == 2


def test_manifest_entries_become_audit_items_with_provenance() -> None:
    """package.json -> merged requests -> audit item keeps origin and scope."""
    from support import load_fixture

    manifest = deps('{"dependencies": {"express": "^5.0.0"}}')
    requests, _, _, _ = merge_package_sources([], "pypi", [manifest])
    routes = {
        "https://registry.npmjs.org/express": load_fixture("npm_express.json"),
        "https://api.npmjs.org/downloads/point/last-week/express": load_fixture(
            "npm_downloads_express.json"
        ),
        "https://api.osv.dev/v1/query": {"vulns": []},
    }

    async def run():
        async with PackageAuditor(
            config=HttpConfig(attempts=1, backoff_base=0.0),
            transport=make_transport(routes),
            now=now_fixed,
        ) as auditor:
            return await auditor.audit(requests[0])

    item = asyncio.run(run())
    assert item["ecosystem"] == "npm"
    assert item["found_in"] == "manifest_text"
    assert item["dependency_scope"] == "runtime"
    assert item["version_resolved"] == "5.3.0"


def test_parse_package_string_supports_every_prefix() -> None:
    from src.auditor import parse_package_string

    cases = {
        "cargo:serde": ("cargo", "serde", None),
        "crates.io:serde": ("cargo", "serde", None),
        "go:github.com/gin-gonic/gin@v1.9.1": ("go", "github.com/gin-gonic/gin", "v1.9.1"),
        "maven:org.apache.logging.log4j:log4j-core@2.14.1": (
            "maven",
            "org.apache.logging.log4j:log4j-core",
            "2.14.1",
        ),
        "rubygems:rails@8.0.0": ("rubygems", "rails", "8.0.0"),
        "gem:rails": ("rubygems", "rails", None),
        "packagist:symfony/http-kernel@6.4.0": ("packagist", "symfony/http-kernel", "6.4.0"),
        "composer:symfony/http-kernel": ("packagist", "symfony/http-kernel", None),
        "nuget:Newtonsoft.Json@13.0.3": ("nuget", "Newtonsoft.Json", "13.0.3"),
        "dotnet:Newtonsoft.Json": ("nuget", "Newtonsoft.Json", None),
    }
    for text, expected in cases.items():
        request = parse_package_string(text)
        assert (request.ecosystem, request.name, request.version) == expected, text


def test_package_request_origin_defaults() -> None:
    request = PackageRequest("npm", "express")
    assert request.origin is None and request.scope is None
