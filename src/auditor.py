"""Package security, license and slopsquatting audit engine.

Everything here talks to free, official APIs only:

* PyPI metadata           https://pypi.org/pypi/{name}/json
* PyPI download stats     https://pypistats.org/api/packages/{name}/recent
* npm registry metadata   https://registry.npmjs.org/{name}
* npm download stats      https://api.npmjs.org/downloads/point/last-week/{name}
* crates.io metadata      https://crates.io/api/v1/crates/{name}
* Go module proxy         https://proxy.golang.org/{module}/@v/list, /@latest, /@v/{v}.info
* OSV.dev vulnerabilities https://api.osv.dev/v1/query
* GitHub repository       https://api.github.com/repos/{owner}/{repo}  (optional token)

The module is deliberately free of any Apify SDK import so it can be unit
tested, scripted and reused outside the Actor runtime.
"""


from __future__ import annotations

import asyncio
import json
import math
import os
import random
import re
import time
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any
from urllib.parse import quote, unquote, urlparse

import httpx
from packaging.licenses import (
    InvalidLicenseExpression,
    canonicalize_license_expression,
)
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

MAX_PACKAGES = 200
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
USER_AGENT = (
    "apify-package-auditor/0.2 "
    "(+https://apify.com/roselike_nicotiana/apify-package-auditor; dependency security audit actor)"
)

ECOSYSTEMS = ("pypi", "npm", "cargo", "go", "maven", "rubygems", "packagist", "nuget")
ECOSYSTEM_ALIASES = {
    "pypi": "pypi",
    "pip": "pypi",
    "python": "pypi",
    "python3": "pypi",
    "npm": "npm",
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "js": "npm",
    "cargo": "cargo",
    "crates": "cargo",
    "crates.io": "cargo",
    "cratesio": "cargo",
    "rust": "cargo",
    "go": "go",
    "golang": "go",
    "gomod": "go",
    "go modules": "go",
    "maven": "maven",
    "mvn": "maven",
    "java": "maven",
    "kotlin": "maven",
    "gradle": "maven",
    "rubygems": "rubygems",
    "ruby": "rubygems",
    "gem": "rubygems",
    "gems": "rubygems",
    "packagist": "packagist",
    "composer": "packagist",
    "php": "packagist",
    "nuget": "nuget",
    "dotnet": "nuget",
    "csharp": "nuget",
    "c#": "nuget",
    ".net": "nuget",
    "aspnet": "nuget",
}
REGISTRY_LABEL = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "go": "the Go module proxy",
    "maven": "Maven Central",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
    "nuget": "NuGet",
}
# OSV spells several ecosystems differently from the registry API.
OSV_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "cargo": "crates.io",
    "go": "Go",
    "maven": "Maven",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
    "nuget": "NuGet",
}
# Ecosystems whose versions are ordered by the forgiving parser (not strict semver).
LOOSE_ECOSYSTEMS = ("maven", "rubygems", "packagist", "nuget")

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

VERDICT_SAFE = "SAFE"
VERDICT_CAUTION = "CAUTION"
VERDICT_BLOCK = "BLOCK"
VERDICT_UNKNOWN = "UNKNOWN"

# A small, curated set of names worth impersonating. Typosquat detection works
# offline against this list; it is not meant to be exhaustive.
POPULAR_PACKAGES: dict[str, tuple[str, ...]] = {
    "pypi": (
        "requests", "urllib3", "numpy", "pandas", "flask", "django", "fastapi",
        "scipy", "pytest", "setuptools", "pip", "boto3", "sqlalchemy", "pydantic",
        "click", "jinja2", "pyyaml", "cryptography", "aiohttp", "httpx", "tqdm",
        "openai", "anthropic", "langchain", "transformers", "torch", "tensorflow",
        "matplotlib", "pillow", "beautifulsoup4", "scrapy", "celery", "redis",
        "psycopg2", "docker", "kubernetes", "protobuf", "grpcio", "websockets",
        "python-dotenv", "rich", "typer", "ollama", "litellm", "uvicorn",
    ),
    "cargo": (
        "serde", "serde_json", "tokio", "rand", "regex", "anyhow", "thiserror",
        "clap", "log", "env_logger", "tracing", "reqwest", "hyper", "axum",
        "actix-web", "chrono", "itertools", "lazy_static", "once_cell", "bytes",
        "futures", "async-trait", "parking_lot", "rayon", "crossbeam", "nom",
        "syn", "quote", "proc-macro2", "criterion", "tempfile", "uuid", "url",
        "indexmap", "hashbrown", "base64", "hex", "sha2", "ring", "rustls",
        "openssl", "tower", "tracing-subscriber", "toml", "libc", "cc",
    ),
    "go": (
        "github.com/gin-gonic/gin", "github.com/labstack/echo/v4", "github.com/gofiber/fiber/v2",
        "github.com/gorilla/mux", "github.com/spf13/cobra", "github.com/spf13/viper",
        "github.com/stretchr/testify", "github.com/sirupsen/logrus", "github.com/pkg/errors",
        "github.com/google/uuid", "github.com/go-sql-driver/mysql", "github.com/lib/pq",
        "github.com/jackc/pgx/v5", "github.com/redis/go-redis/v9", "gorm.io/gorm",
        "github.com/aws/aws-sdk-go", "github.com/aws/aws-sdk-go-v2", "go.uber.org/zap",
        "golang.org/x/crypto", "golang.org/x/net", "golang.org/x/text", "golang.org/x/sync",
        "golang.org/x/time", "google.golang.org/grpc", "google.golang.org/protobuf",
        "github.com/gorilla/websocket", "github.com/prometheus/client_golang",
        "github.com/hashicorp/go-multierror", "github.com/joho/godotenv", "github.com/caarlos0/env/v10",
        "github.com/google/go-cmp", "github.com/dustin/go-humanize", "github.com/fatih/color",
        "github.com/mattn/go-isatty", "gopkg.in/yaml.v3", "github.com/jinzhu/gorm",
        "github.com/golang-jwt/jwt/v5", "github.com/go-chi/chi/v5", "github.com/rs/zerolog",
    ),
    "maven": (
        "org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-api",
        "org.springframework:spring-core", "org.springframework.boot:spring-boot-starter-web",
        "org.springframework.boot:spring-boot-starter", "com.google.guava:guava",
        "com.google.code.gson:gson", "com.fasterxml.jackson.core:jackson-databind",
        "org.apache.commons:commons-lang3", "commons-io:commons-io", "junit:junit",
        "org.junit.jupiter:junit-jupiter", "org.mockito:mockito-core", "org.slf4j:slf4j-api",
        "ch.qos.logback:logback-classic", "org.apache.httpcomponents:httpclient",
        "org.projectlombok:lombok", "io.netty:netty-handler", "com.squareup.okhttp3:okhttp",
        "org.jetbrains.kotlin:kotlin-stdlib", "org.hibernate.orm:hibernate-core",
        "org.postgresql:postgresql", "mysql:mysql-connector-java", "io.projectreactor:reactor-core",
        "org.apache.spark:spark-core_2.12", "org.scala-lang:scala-library", "com.h2database:h2",
        "org.testng:testng", "org.apache.maven:maven-core", "org.gradle:gradle-tooling-api",
        "io.micrometer:micrometer-core", "org.springframework.security:spring-security-core",
        "org.apache.kafka:kafka-clients", "com.amazonaws:aws-java-sdk-s3",
        "software.amazon.awssdk:s3", "org.openjfx:javafx-controls",
        "org.apache.poi:poi-ooxml", "com.google.protobuf:protobuf-java",
        "org.yaml:snakeyaml", "org.xmlunit:xmlunit-core",
    ),
    "rubygems": (
        "rails", "rake", "bundler", "rack", "sinatra", "nokogiri", "puma", "sidekiq",
        "rspec", "minitest", "thor", "json", "redis", "pg", "mysql2", "sqlite3",
        "devise", "pundit", "rubocop", "faker", "capybara", "selenium-webdriver",
        "aws-sdk-s3", "faraday", "httparty", "jwt", "bcrypt", "dotenv", "kaminari",
        "carrierwave", "activeadmin", "turbo-rails", "stimulus-rails", "importmap-rails",
        "hotwire-rails", "webpacker", "sprockets", "aasm", "wicked_pdf", "prawn",
        "rubyzip", "concurrent-ruby", "activesupport", "activerecord", "actionpack",
        "actioncable", "sidekiq-cron", "graphql", "dry-validation", "tzinfo",
    ),
    "packagist": (
        "symfony/http-kernel", "symfony/console", "symfony/framework-bundle",
        "symfony/yaml", "symfony/http-foundation", "laravel/framework", "laravel/tinker",
        "guzzlehttp/guzzle", "monolog/monolog", "psr/log", "psr/http-message",
        "doctrine/orm", "doctrine/dbal", "phpunit/phpunit", "phpmailer/phpmailer",
        "twig/twig", "vlucas/phpdotenv", "ramsey/uuid", "nesbot/carbon", "predis/predis",
        "aws/aws-sdk-php", "league/flysystem", "intervention/image", "spatie/laravel-permission",
        "barryvdh/laravel-debugbar", "fakerphp/faker", "mockery/mockery", "phpseclib/phpseclib",
        "swiftmailer/swiftmailer", "composer/composer", "symfony/process", "symfony/filesystem",
        "symfony/event-dispatcher", "symfony/routing", "symfony/var-dumper", "livewire/livewire",
        "inertiajs/inertia-laravel", "filament/filament", "maatwebsite/excel",
    ),
    "nuget": (
        "Newtonsoft.Json", "Microsoft.Extensions.Logging", "Microsoft.Extensions.DependencyInjection",
        "Microsoft.EntityFrameworkCore", "Microsoft.AspNetCore.Mvc", "Serilog", "AutoMapper",
        "Dapper", "NUnit", "xunit", "Moq", "FluentAssertions", "Polly", "MediatR",
        "RestSharp", "Swashbuckle.AspNetCore", "Microsoft.IdentityModel.JsonWebTokens",
        "System.Text.Json", "Microsoft.Data.SqlClient", "Npgsql", "StackExchange.Redis",
        "Hangfire", "CsvHelper", "FluentValidation", "Bogus", "Serilog.AspNetCore",
        "Microsoft.AspNetCore.Authentication.JwtBearer", "Microsoft.NET.Test.Sdk",
        "coverlet.collector", "Castle.Core", "RabbitMQ.Client", "Azure.Storage.Blobs",
        "Microsoft.Graph", "Grpc.Net.Client", "protobuf-net", "AngleSharp", "SixLabors.ImageSharp",
        "MailKit", "Quartz", "MassTransit",
    ),
    "npm": (
        "react", "react-dom", "express", "lodash", "axios", "typescript", "next",
        "vue", "angular", "svelte", "webpack", "vite", "eslint", "prettier",
        "jest", "mocha", "chai", "socket.io", "mongoose", "sequelize", "prisma",
        "dotenv", "cors", "body-parser", "chalk", "commander", "yargs", "debug",
        "moment", "dayjs", "uuid", "zod", "redux", "jquery", "bootstrap",
        "tailwindcss", "styled-components", "electron", "puppeteer", "playwright",
        "nodemon", "ts-node", "babel", "rollup", "esbuild", "openai", "langchain",
        "anthropic", "node-fetch", "undici", "glob", "minimist", "semver",
    ),
}

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def _source_entry(name: str, result: HttpResult) -> dict[str, Any]:
    """One transparency row for the `sources` array in a dataset item."""
    return {
        "name": name,
        "url": result.url,
        "status": result.status,
        "http_status": result.http_status,
        "elapsed_ms": result.elapsed_ms,
        "detail": None if result.status == "ok" else result.error,
    }


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def parse_datetime(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def days_between(later: datetime | None, earlier: datetime | None) -> int | None:
    if later is None or earlier is None:
        return None
    return max(0, int((later - earlier).total_seconds() // 86400))


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalisation."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def clamp(value: int, low: int = 0, high: int = 100) -> int:
    return max(low, min(high, value))


def _reason(code: str, message: str, impact: int = 0, **extra: Any) -> dict[str, Any]:
    reason: dict[str, Any] = {"code": code, "message": message, "impact": impact}
    reason.update(extra)
    return reason


# ---------------------------------------------------------------------------
# input parsing
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class PackageRequest:
    ecosystem: str
    name: str
    version: str | None = None
    raw: str | None = None
    origin: str | None = None
    scope: str | None = None

    @property
    def canonical_name(self) -> str:
        return canonical_package_name(self.ecosystem, self.name)

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.canonical_name}@{self.version or 'latest'}"


def canonical_package_name(ecosystem: str, name: str) -> str:
    """Registry-aware name normalisation used for dedupe and OSV matching."""
    text = (name or "").strip()
    if ecosystem == "pypi":
        return normalize_pypi_name(text)
    if ecosystem == "go":
        return text.rstrip("/").lower()
    return text.lower()


def osv_package_name(ecosystem: str, name: str) -> str:
    """The spelling OSV expects for a package name."""
    text = (name or "").strip()
    if ecosystem == "pypi":
        return normalize_pypi_name(text)
    if ecosystem == "go":
        return text.rstrip("/")
    if ecosystem in {"packagist", "maven", "nuget"}:
        return text.lower() if ecosystem == "packagist" else text
    return text


_NAME_RE = {
    "pypi": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"),
    "npm": re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "cargo": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"),
    "go": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~+-]*(?:/[A-Za-z0-9._~+-]+)+$"),
    "maven": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "rubygems": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$"),
    "packagist": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$"),
    "nuget": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$"),
}
_VERSION_RE = re.compile(r"^[<>=~^!*\s]{0,4}[A-Za-z0-9][A-Za-z0-9.*+!_<>=\s^~|,;\[\]()-]{0,119}$")


def _normalize_cargo_requirement(value: str) -> str:
    """Cargo's bare ``1.2`` means ``^1.2``; a full ``1.2.3`` is read as an exact pin."""
    text = value.strip()
    if not text or text in {"*", "latest"}:
        return text
    if text.startswith(("^", "~", ">", "<", "=", "!")) or "," in text or " " in text:
        return text
    if re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", text):
        return text.lstrip("v") if text.startswith("v") else text
    if re.fullmatch(r"v?\d+(?:\.\d+)?(?:\.(?:x|X|\*))?", text):
        return "^" + text.lstrip("v")
    return text

_PYPI_COMPARATOR_RE = re.compile(r"^(==|>=|<=|~=|!=|>|<)\s*(.+)$")


class InvalidPackage(ValueError):
    """Raised when an input entry cannot be turned into a package request."""


def parse_package_string(text: str, default_ecosystem: str = "pypi") -> PackageRequest:
    """Parse ``pypi:requests==2.31.0`` / ``npm:@scope/pkg@1.2.3`` / ``requests``."""
    raw = text
    value = (text or "").strip()
    if not value:
        raise InvalidPackage("empty package entry")

    ecosystem = default_ecosystem
    head, sep, rest = value.partition(":")
    if sep and head.strip().lower() in ECOSYSTEM_ALIASES:
        ecosystem = ECOSYSTEM_ALIASES[head.strip().lower()]
        value = rest.strip()
    if not value:
        raise InvalidPackage(f"no package name after the ecosystem prefix in {raw!r}")

    version: str | None = None
    if ecosystem == "pypi":
        if "==" in value:
            name_part, _, version_part = value.partition("==")
            version = version_part.strip() or None
            value = name_part.strip()
        elif ">=" in value or "<=" in value or "~=" in value or "!=" in value:
            match = re.search(r"(>=|<=|~=|!=|>|<)", value)
            if match is None:  # pragma: no cover - guarded by the branch above
                raise InvalidPackage(f"cannot parse version constraint in {raw!r}")
            value, version = value[: match.start()].strip(), value[match.start():].strip()
    else:
        # every non-PyPI ecosystem uses @ before the version selector; npm
        # scoped names also start with @, hence rfind()
        at = value.rfind("@")
        if at > 0:
            value, version = value[:at].strip(), value[at + 1:].strip() or None
        if version is not None and ecosystem == "cargo":
            version = _normalize_cargo_requirement(version) or None

    if not value:
        raise InvalidPackage(f"no package name in {raw!r}")
    if len(value) > 214:
        raise InvalidPackage("package name is longer than 214 characters")
    if not _NAME_RE[ecosystem].match(value):
        raise InvalidPackage(f"{value!r} is not a valid {REGISTRY_LABEL[ecosystem]} package name")
    if version is not None and not _VERSION_RE.match(version):
        raise InvalidPackage(f"{version!r} is not a usable version selector")
    return PackageRequest(ecosystem=ecosystem, name=value, version=version, raw=raw)


def coerce_request(
    entry: Any,
    default_ecosystem: str = "pypi",
    *,
    origin: str | None = None,
    scope: str | None = None,
) -> PackageRequest:
    if isinstance(entry, str):
        request = parse_package_string(entry, default_ecosystem)
        if origin or scope:
            request = PackageRequest(
                ecosystem=request.ecosystem,
                name=request.name,
                version=request.version,
                raw=request.raw,
                origin=origin,
                scope=scope,
            )
        return request
    if isinstance(entry, Mapping):
        ecosystem_raw = str(entry.get("ecosystem") or entry.get("registry") or default_ecosystem)
        ecosystem = ECOSYSTEM_ALIASES.get(ecosystem_raw.strip().lower())
        if ecosystem is None:
            raise InvalidPackage(
                f"unsupported ecosystem {ecosystem_raw!r} (use pypi, npm, cargo, go, maven, "
                "rubygems, packagist or nuget)"
            )
        name = str(entry.get("name") or entry.get("package") or "").strip()
        version_value = entry.get("version")
        version = str(version_value).strip() if version_value not in (None, "") else None
        if version is not None and ecosystem == "cargo":
            version = _normalize_cargo_requirement(version) or None
        if not name:
            raise InvalidPackage("package object without a name")
        if not _NAME_RE[ecosystem].match(name):
            raise InvalidPackage(f"{name!r} is not a valid {REGISTRY_LABEL[ecosystem]} package name")
        if version is not None and not _VERSION_RE.match(version):
            raise InvalidPackage(f"{version!r} is not a usable version selector")
        return PackageRequest(
            ecosystem=ecosystem,
            name=name,
            version=version,
            raw=str(entry),
            origin=origin,
            scope=scope,
        )
    raise InvalidPackage(f"unsupported package entry type: {type(entry).__name__}")


@dataclass(slots=True)
class InvalidEntry:
    raw: Any
    error: str


def normalize_packages(
    entries: Any, default_ecosystem: str = "pypi"
) -> tuple[list[PackageRequest], list[InvalidEntry], list[str]]:
    """Turn the raw ``packages`` input into requests plus per-entry errors.

    Returns ``(requests, invalid_entries, warnings)``. Duplicates are removed
    (first occurrence wins) and anything past ``MAX_PACKAGES`` is dropped.
    """
    warnings: list[str] = []
    if entries is None:
        return [], [], ["no packages were provided"]
    if isinstance(entries, (str, Mapping)):
        entries = [entries]
    if not isinstance(entries, Sequence):
        return [], [InvalidEntry(raw=entries, error="packages must be a list")], warnings

    default = ECOSYSTEM_ALIASES.get(str(default_ecosystem).strip().lower(), "pypi")
    requests: list[PackageRequest] = []
    invalid: list[InvalidEntry] = []
    seen: set[str] = set()

    for entry in list(entries)[: MAX_PACKAGES + 1]:
        try:
            request = coerce_request(entry, default)
        except InvalidPackage as exc:
            invalid.append(InvalidEntry(raw=entry, error=str(exc)))
            continue
        if request.key in seen:
            warnings.append(f"duplicate package skipped: {request.ecosystem}:{request.name}")
            continue
        seen.add(request.key)
        requests.append(request)

    if len(entries) > MAX_PACKAGES:
        warnings.append(
            f"only the first {MAX_PACKAGES} packages were audited ({len(entries)} were provided)"
        )
        requests = requests[:MAX_PACKAGES]
    return requests, invalid, warnings


# ---------------------------------------------------------------------------
# versions (PEP 440 for PyPI, a compact semver range matcher for npm)
# ---------------------------------------------------------------------------

_SEMVER_RE = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


@dataclass(frozen=True, slots=True, order=False)
class SemVer:
    major: int
    minor: int
    patch: int
    build: int
    pre: tuple[Any, ...]
    raw: str

    def _cmp_tuple(self) -> tuple[Any, ...]:
        # A release without a pre-release tag sorts above any pre-release of
        # the same version, hence the 1/0 flag.
        return (self.major, self.minor, self.patch, self.build,
                0 if self.pre else 1, self.pre)

    def __lt__(self, other: SemVer) -> bool:  # type: ignore[override]
        return self._cmp_tuple() < other._cmp_tuple()

    def __le__(self, other: SemVer) -> bool:
        return self._cmp_tuple() <= other._cmp_tuple()

    def __gt__(self, other: SemVer) -> bool:
        return self._cmp_tuple() > other._cmp_tuple()

    def __ge__(self, other: SemVer) -> bool:
        return self._cmp_tuple() >= other._cmp_tuple()

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SemVer) and self._cmp_tuple() == other._cmp_tuple()

    def __hash__(self) -> int:
        return hash(self._cmp_tuple())


def parse_semver(text: str) -> SemVer | None:
    match = _SEMVER_RE.match((text or "").strip())
    if not match:
        return None
    major, minor, patch, build, pre = match.groups()
    pre_parts: list[Any] = []
    for part in (pre or "").split("."):
        if not part:
            continue
        pre_parts.append((0, int(part)) if part.isdigit() else (1, part))
    return SemVer(
        major=int(major),
        minor=int(minor or 0),
        patch=int(patch or 0),
        build=int(build or 0),
        pre=tuple(pre_parts),
        raw=text.strip(),
    )


def _npm_range_tokens(selector: str) -> list[list[str]]:
    """Split an npm range into OR groups of AND-ed comparators."""
    groups: list[list[str]] = []
    for alternative in selector.split("||"):
        part = alternative.strip()
        if not part:
            continue
        # hyphen range: 1.2.3 - 2.0.0
        hyphen = re.match(r"^(\S+)\s+-\s+(\S+)$", part)
        if hyphen:
            groups.append([f">={hyphen.group(1)}", f"<={hyphen.group(2)}"])
            continue
        part = part.replace(",", " ")
        groups.append([token for token in re.split(r"\s+", part) if token])
    return groups


def _npm_comparator_ok(comparator: str, version: SemVer) -> bool:
    comparator = comparator.strip()
    if comparator in ("", "*", "x", "X", "latest"):
        return True
    match = re.match(r"^(\^|~|>=|<=|>|<|=)?\s*(.+)$", comparator)
    if not match:  # pragma: no cover - defensive
        return False
    operator, raw_target = match.group(1) or "=", match.group(2)
    wildcard = raw_target.lower().replace(" ", "")
    if wildcard in ("*", "x", ""):
        return True

    target = parse_semver(raw_target)
    if target is None:
        return False

    # Partial versions (1.2 or 1) act as ranges, not exact pins.
    parts = re.findall(r"\d+", raw_target)
    partial = len(parts) < 3 or bool(re.search(r"[xX*]", raw_target))

    if operator in ("^", "~"):
        lower = target
        if operator == "~":
            if len(parts) >= 2:
                upper_parts = [target.major, target.minor + 1, 0, 0]
            else:
                upper_parts = [target.major + 1, 0, 0, 0]
        else:
            if target.major > 0 or len(parts) < 2:
                upper_parts = [target.major + 1, 0, 0, 0]
            elif target.minor > 0 or len(parts) < 3:
                upper_parts = [0, target.minor + 1, 0, 0]
            else:
                upper_parts = [0, 0, target.patch + 1, 0]
        upper = SemVer(upper_parts[0], upper_parts[1], upper_parts[2], upper_parts[3], (), "")
        return version >= lower and version < upper

    if operator == "=":
        if partial:
            if len(parts) == 1:
                return version.major == target.major
            return version.major == target.major and version.minor == target.minor
        return version == target
    if operator == ">=":
        return version >= target
    if operator == "<=":
        if partial and len(parts) == 1:
            return version.major <= target.major
        if partial and len(parts) == 2:
            return version.major < target.major or (
                version.major == target.major and version.minor <= target.minor
            )
        return version <= target
    if operator == ">":
        if partial and len(parts) == 2:
            return version.major > target.major or (
                version.major == target.major and version.minor > target.minor
            )
        return version > target
    if operator == "<":
        return version < target
    return False


def npm_satisfies(version: str, selector: str) -> bool:
    parsed = parse_semver(version)
    if parsed is None:
        return False
    selector = (selector or "").strip()
    if selector in ("", "*", "latest"):
        return not parsed.pre
    for group in _npm_range_tokens(selector):
        if all(_npm_comparator_ok(token, parsed) for token in group):
            return not (parsed.pre and not _selector_allows_prerelease(selector))
    return False


def _selector_allows_prerelease(selector: str) -> bool:
    """npm ranges only match pre-releases when they mention one themselves."""
    return any(
        re.match(r"^[\^~<>=]*\s*v?\d+(\.\d+){0,2}-", token)
        for token in re.split(r"[\s,]+|\.{2}", selector)
        if token
    )


def pick_highest_npm(versions: Iterable[str], selector: str) -> str | None:
    candidates = [
        (parsed, raw)
        for raw in versions
        if (parsed := parse_semver(raw)) is not None and npm_satisfies(raw, selector)
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


# ---------------------------------------------------------------------------
# loose version ordering + ranges for Maven, RubyGems, Packagist and NuGet
# ---------------------------------------------------------------------------

_VERSION_SPLIT_RE = re.compile(r"[.\-_+ ]+")
_PRERELEASE_TEXT_RE = re.compile(
    r"(?:^|[.\-_+])(alpha|beta|rc|pre|preview|dev|snapshot|nightly)(?:[.\-_]?\d+)*$", re.I
)
_RELEASE_WORDS = {"release", "final", "ga", "stable"}


def loose_version_key(text: str) -> tuple[tuple[int, int, str], ...] | None:
    """A forgiving version key: numeric chunks compare numerically, the rest
    lexically, and a missing chunk counts as a released ``0``."""
    value = (text or "").strip()
    if not value:
        return None
    items: list[tuple[int, int, str]] = []
    for part in _VERSION_SPLIT_RE.split(value.lower()):
        if not part:
            continue
        if part in _RELEASE_WORDS:
            # 2.0.0.RELEASE / 1.0.0.Final / 3.0-GA are plain releases
            continue
        match = re.match(r"^(\d+)(.*)$", part)
        if match:
            number, suffix = int(match.group(1)), match.group(2)
            if not suffix or suffix in _RELEASE_WORDS:
                items.append((1, number, ""))
            else:
                items.append((0, number, suffix))
        else:
            items.append((0, 0, part))
    return tuple(items) or None


@dataclass(frozen=True, slots=True)
class LooseVersion:
    raw: str
    key: tuple[tuple[int, int, str], ...]

    @classmethod
    def parse(cls, text: str | None) -> LooseVersion | None:
        key = loose_version_key(text or "")
        return cls(str(text), key) if key else None

    def _padded(self, width: int) -> tuple[Any, ...]:
        return self.key + ((1, 0, ""),) * (width - len(self.key))

    def compare(self, other: LooseVersion) -> int:
        width = max(len(self.key), len(other.key))
        mine, theirs = self._padded(width), other._padded(width)
        return (mine > theirs) - (mine < theirs)

    def __lt__(self, other: LooseVersion) -> bool:  # type: ignore[override]
        return self.compare(other) < 0

    def __le__(self, other: LooseVersion) -> bool:
        return self.compare(other) <= 0

    def __gt__(self, other: LooseVersion) -> bool:
        return self.compare(other) > 0

    def __ge__(self, other: LooseVersion) -> bool:
        return self.compare(other) >= 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, LooseVersion) and self.compare(other) == 0

    def __hash__(self) -> int:
        return hash(self.key)


def is_prerelease_version(text: str) -> bool:
    return bool(_PRERELEASE_TEXT_RE.search((text or "").strip()))


_TOKEN_RE = re.compile(r"(?:~>|\^|~|>=|<=|==|!=|>|<|=)\s*[^\s,]+|[^\s,]+")


def _caret_upper(parts: list[int]) -> str:
    major = parts[0]
    minor = parts[1] if len(parts) > 1 else 0
    if major > 0 or len(parts) == 1:
        return f"{major + 1}.0.0"
    if minor > 0 or len(parts) == 2:
        return f"0.{minor + 1}.0"
    return f"0.0.{(parts[2] if len(parts) > 2 else 0) + 1}"


def _loose_token_ok(token: str, current: LooseVersion) -> bool:
    token = re.sub(r"\s+", "", token)
    if token in {"", "*", "x", "X"}:
        return True
    if token.startswith("~>"):
        body = token[2:]
        target = LooseVersion.parse(body)
        if target is None:
            return False
        parts = [int(number) for number in re.findall(r"\d+", body)]
        if not parts:
            return True
        upper = LooseVersion.parse(
            f"{parts[0]}.{parts[1] + 1}.0" if len(parts) >= 3 else f"{parts[0] + 1}.0.0"
        )
        return current.compare(target) >= 0 and (upper is None or current.compare(upper) < 0)
    if token.startswith("^"):
        body = token[1:]
        target = LooseVersion.parse(body)
        parts = [int(number) for number in re.findall(r"\d+", body)]
        if target is None or not parts:
            return False
        upper = LooseVersion.parse(_caret_upper(parts))
        return current.compare(target) >= 0 and (upper is None or current.compare(upper) < 0)
    if token.startswith("~"):
        body = token[1:]
        target = LooseVersion.parse(body)
        parts = [int(number) for number in re.findall(r"\d+", body)]
        if target is None or not parts:
            return False
        upper = LooseVersion.parse(
            f"{parts[0]}.{parts[1] + 1}.0" if len(parts) >= 2 else f"{parts[0] + 1}.0.0"
        )
        return current.compare(target) >= 0 and (upper is None or current.compare(upper) < 0)
    if "*" in token or re.search(r"[xX]$", token):
        prefix = [part for part in re.split(r"\.", token.lstrip("v")) if part.lower() not in {"x", "*"}]
        key = loose_version_key(".".join(prefix))
        if key is None:
            return True
        return current.key[: len(key)] == key

    match = re.match(r"^(>=|<=|==|!=|>|<|=)(.+)$", token)
    if match:
        operator, body = match.group(1), match.group(2)
        target = LooseVersion.parse(body)
        if target is None:
            return False
        comparison = current.compare(target)
        if operator == ">=":
            return comparison >= 0
        if operator == "<=":
            return comparison <= 0
        if operator == ">":
            return comparison > 0
        if operator == "<":
            return comparison < 0
        if operator == "!=":
            return comparison != 0
        return comparison == 0

    target = LooseVersion.parse(token)
    return target is not None and current.compare(target) == 0


def _bracket_range_ok(chunk: str, current: LooseVersion) -> bool:
    low_inclusive = chunk.startswith("[")
    high_inclusive = chunk.endswith("]")
    inner = chunk[1:-1].strip()
    if "," not in inner:
        target = LooseVersion.parse(inner)
        return target is not None and current.compare(target) == 0
    low_text, _, high_text = inner.partition(",")
    low_text, high_text = low_text.strip(), high_text.strip()
    if low_text:
        target = LooseVersion.parse(low_text)
        if target is None:
            return False
        comparison = current.compare(target)
        if comparison < 0 or (comparison == 0 and not low_inclusive):
            return False
    if high_text:
        target = LooseVersion.parse(high_text)
        if target is None:
            return False
        comparison = current.compare(target)
        if comparison > 0 or (comparison == 0 and not high_inclusive):
            return False
    return True


def loose_satisfies(version: str, selector: str) -> bool:
    """Evaluate Maven/NuGet bracket ranges, Ruby ``~>``, Composer ``^ ~ *``
    and plain comparator lists against a loose version."""
    current = LooseVersion.parse(version)
    if current is None:
        return False
    text = (selector or "").strip()
    if text in {"", "*", "latest", "x", "X"}:
        return True
    if text.startswith(("[", "(")):
        ranges = re.findall(r"[\[(]\s*[^\])]*[\])]", text)
        if ranges:
            return any(_bracket_range_ok(chunk, current) for chunk in ranges)
        return False
    for group in re.split(r"\s*\|\|?\s*", text):
        group = group.strip()
        if not group:
            continue
        tokens = _TOKEN_RE.findall(group)
        if tokens and all(_loose_token_ok(token, current) for token in tokens):
            return True
    return False


def pick_highest_loose(versions: Iterable[str], selector: str) -> str | None:
    selector_text = (selector or "").strip()
    allow_prerelease = is_prerelease_version(selector_text) or "*" in selector_text
    candidates: list[tuple[LooseVersion, str]] = []
    for raw in versions:
        if not allow_prerelease and is_prerelease_version(raw):
            continue
        parsed = LooseVersion.parse(raw)
        if parsed is None or not loose_satisfies(raw, selector_text):
            continue
        candidates.append((parsed, raw))
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


# ---------------------------------------------------------------------------
# dependency manifests
# ---------------------------------------------------------------------------

MANIFEST_FORMATS = (
    "package.json",
    "package-lock.json",
    "requirements.txt",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "Gemfile",
    "composer.json",
)

MANIFEST_ECOSYSTEM = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "requirements.txt": "pypi",
    "pyproject.toml": "pypi",
    "Cargo.toml": "cargo",
    "go.mod": "go",
    "pom.xml": "maven",
    "Gemfile": "rubygems",
    "composer.json": "packagist",
}

_MANIFEST_ALIASES = {
    "package.json": "package.json",
    "packagejson": "package.json",
    "npm": "package.json",
    "package-lock.json": "package-lock.json",
    "packagelock": "package-lock.json",
    "package-lock": "package-lock.json",
    "npm-shrinkwrap.json": "package-lock.json",
    "shrinkwrap": "package-lock.json",
    "lock": "package-lock.json",
    "requirements.txt": "requirements.txt",
    "requirements": "requirements.txt",
    "requirements-*.txt": "requirements.txt",
    "pip": "requirements.txt",
    "pyproject.toml": "pyproject.toml",
    "pyproject": "pyproject.toml",
    "cargo.toml": "Cargo.toml",
    "cargo": "Cargo.toml",
    "go.mod": "go.mod",
    "gomod": "go.mod",
    "pom.xml": "pom.xml",
    "pom": "pom.xml",
    "maven": "pom.xml",
    "gemfile": "Gemfile",
    "gem": "Gemfile",
    "rubygems": "Gemfile",
    "composer.json": "composer.json",
    "composer": "composer.json",
    "packagist": "composer.json",
}

SCOPE_RANK = {
    "runtime": 5,
    "build": 4,
    "optional": 3,
    "peer": 2,
    "dev": 1,
    "indirect": 0,
}

_DEV_GROUP_RE = re.compile(
    r"(dev|test|tests|testing|lint|linter|typing|type|docs?|ci|coverage|bench|benchmark|quality|style)",
    re.I,
)


@dataclass(slots=True)
class ManifestDependency:
    ecosystem: str
    name: str
    version: str | None = None
    scope: str = "runtime"
    raw: str | None = None


@dataclass(slots=True)
class ManifestResult:
    source: str
    format: str | None = None
    dependencies: list[ManifestDependency] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    requested_url: str | None = None
    url: str | None = None
    error: str | None = None
    size_bytes: int = 0

    def to_summary(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "format": self.format,
            "url": self.url,
            "requested_url": self.requested_url,
            "packages_read": len(self.dependencies),
            "pscopes": {
                scope: sum(1 for dep in self.dependencies if dep.scope == scope)
                for scope in sorted({dep.scope for dep in self.dependencies})
            },
            "skipped_count": len(self.skipped),
            "skipped": self.skipped[:50],
            "warnings": self.warnings,
            "error": self.error,
        }


class _ManifestCollector:
    """Collects verified dependencies, de-duplicating and tracking skips."""

    def __init__(self, ecosystem: str, include_dev: bool = True) -> None:
        self.ecosystem = ecosystem
        self.include_dev = include_dev
        self.items: dict[str, ManifestDependency] = {}
        self.skipped: list[dict[str, str]] = []

    def skip(self, raw: str, reason: str) -> None:
        if len(self.skipped) < 200:
            self.skipped.append({"entry": raw.strip()[:300], "reason": reason})

    def add(
        self, name: str, version: str | None, scope: str = "runtime", raw: str | None = None
    ) -> None:
        name = (name or "").strip().strip('"').strip("'")
        if not name:
            self.skip(raw or "", "empty package name")
            return
        if scope == "dev" and not self.include_dev:
            return
        if not _NAME_RE[self.ecosystem].match(name):
            self.skip(raw or name, f"{name!r} is not a valid {REGISTRY_LABEL[self.ecosystem]} name")
            return
        if version is not None:
            version = str(version).strip().strip('"').strip("'")
            if not version or version.lower() in {"latest", "*", "x"}:
                version = None
        if version is not None and self.ecosystem == "cargo":
            version = _normalize_cargo_requirement(version) or None
        if version is not None and not _VERSION_RE.match(version):
            self.skip(raw or f"{name}@{version}", f"{version!r} is not a usable version selector")
            return
        key = f"{canonical_package_name(self.ecosystem, name)}@{version or 'latest'}"
        existing = self.items.get(key)
        if existing is not None:
            if SCOPE_RANK.get(scope, 0) > SCOPE_RANK.get(existing.scope, 0):
                existing.scope = scope
            return
        self.items[key] = ManifestDependency(
            ecosystem=self.ecosystem,
            name=name,
            version=version,
            scope=scope,
            raw=raw,
        )

    def add_pypi_spec(self, spec: str, scope: str = "runtime") -> None:
        text = spec.strip()
        if not text:
            return
        try:
            request = parse_package_string(f"pypi:{text}")
        except InvalidPackage as exc:
            self.skip(text, str(exc))
            return
        self.add(request.name, request.version, scope, raw=text)


def detect_manifest_format(text: str, filename: str | None = None) -> str | None:
    """Detect the manifest format from a filename hint and then the content."""
    if filename:
        base = unquote(filename).strip().split("?")[0].rstrip("/")
        base = base.rsplit("/", 1)[-1]
        lowered = base.lower()
        if lowered in {"package-lock.json", "npm-shrinkwrap.json"}:
            return "package-lock.json"
        if lowered == "package.json":
            return "package.json"
        if lowered == "pyproject.toml":
            return "pyproject.toml"
        if lowered == "cargo.toml":
            return "Cargo.toml"
        if lowered == "cargo.lock":
            return None
        if lowered == "go.mod":
            return "go.mod"
        if lowered == "pom.xml":
            return "pom.xml"
        if lowered == "gemfile":
            return "Gemfile"
        if lowered == "composer.json":
            return "composer.json"
        if lowered.startswith("requirements") and lowered.endswith(".txt"):
            return "requirements.txt"

    body = (text or "").lstrip("\ufeff").strip()
    if not body:
        return None
    if body.startswith("{"):
        try:
            data = json.loads(body)
        except ValueError:
            return None
        if not isinstance(data, dict):
            return None
        if "lockfileVersion" in data or isinstance(data.get("packages"), dict):
            return "package-lock.json"
        if "require" in data or "require-dev" in data or "autoload" in data:
            return "composer.json"
        return "package.json"
    if body.startswith("<"):
        return "pom.xml"
    if re.search(r"^\s*\[(?:project|build-system|tool\.[A-Za-z0-9_.-]+)\]", body, re.M):
        return "pyproject.toml"
    if re.search(
        r"^\s*\[(?:package|workspace|dependencies|dev-dependencies|build-dependencies|"
        r"features|target\.[^\]]*)\]",
        body,
        re.M,
    ):
        return "Cargo.toml"
    if re.search(r"^\s*require\s*\(", body, re.M) or re.match(r"^\s*module\s+\S+", body):
        return "go.mod"
    if re.search(r"^\s*gem\s+['\"]", body, re.M) or re.search(r"^\s*source\s+['\"]https://rubygems\.org", body, re.M):
        return "Gemfile"
    return "requirements.txt"


def _logical_lines(text: str) -> Iterable[str]:
    buffer = ""
    for line in (text or "").splitlines():
        if line.rstrip().endswith("\\"):
            buffer += line.rstrip()[:-1] + " "
            continue
        yield buffer + line
        buffer = ""
    if buffer:
        yield buffer


def _dev_group(name: str) -> bool:
    return bool(_DEV_GROUP_RE.search(name or ""))


def _parse_package_json(text: str, collector: _ManifestCollector) -> None:
    data = json.loads(text.lstrip("\ufeff"))
    if not isinstance(data, dict):
        raise ValueError("package.json must contain a JSON object")
    for section, scope in (
        ("dependencies", "runtime"),
        ("devDependencies", "dev"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "peer"),
    ):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        if scope == "dev" and not collector.include_dev:
            continue
        for name, value in block.items():
            if not isinstance(value, str):
                collector.skip(f"{name}: {value!r}", "version is not a string")
                continue
            spec = value.strip()
            raw = f"{name}@{spec}"
            if spec.startswith("npm:"):
                alias = spec[4:]
                at = alias.rfind("@")
                if at > 0:
                    collector.add(alias[:at], alias[at + 1:], scope, raw=raw)
                else:
                    collector.add(alias, None, scope, raw=raw)
                continue
            if re.match(r"^(?:git\+|git:|github:|https?:|file:|link:|portal:|workspace:|patch:)", spec):
                collector.skip(raw, "non-registry dependency (git, file, workspace or URL)")
                continue
            collector.add(name, spec or None, scope, raw=raw)


def _lock_path_name(path: str) -> str | None:
    marker = "node_modules/"
    index = path.rfind(marker)
    if index < 0:
        return None
    return path[index + len(marker):] or None


def _parse_package_lock(text: str, collector: _ManifestCollector) -> None:
    data = json.loads(text.lstrip("\ufeff"))
    if not isinstance(data, dict):
        raise ValueError("package-lock.json must contain a JSON object")
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, document in packages.items():
            if not path or not isinstance(document, dict):
                continue
            if document.get("link") or document.get("extraneous"):
                continue
            name = _lock_path_name(path)
            if not name:
                continue
            if document.get("dev"):
                scope = "dev"
            elif document.get("optional"):
                scope = "optional"
            elif document.get("peer"):
                scope = "peer"
            else:
                scope = "runtime"
            collector.add(name, document.get("version"), scope, raw=path)
        return

    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        _walk_lock_v1(dependencies, collector)
        return
    raise ValueError("package-lock.json has neither a 'packages' nor a 'dependencies' section")


def _walk_lock_v1(dependencies: Mapping[str, Any], collector: _ManifestCollector) -> None:
    for name, document in dependencies.items():
        if not isinstance(document, dict):
            continue
        scope = "dev" if document.get("dev") else "runtime"
        if scope != "dev" or collector.include_dev:
            collector.add(name, document.get("version"), scope, raw=name)
        nested = document.get("dependencies")
        if isinstance(nested, dict):
            _walk_lock_v1(nested, collector)


def _parse_requirements(text: str, collector: _ManifestCollector) -> None:
    for raw_line in _logical_lines(text):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            option = line.split()[0]
            collector.skip(line, f"pip option {option} is not an installable package")
            continue
        spec = re.sub(r"\s+#.*$", "", line).strip()
        if not spec:
            continue
        if ";" in spec:
            spec = spec.split(";", 1)[0].strip()
        spec = re.sub(r"--hash[=\s]+\S+", "", spec).strip()
        if not spec:
            continue
        if " @ " in spec:
            collector.add(spec.split(" @ ", 1)[0], None, "runtime", raw=line)
            continue
        spec = re.sub(r"\[[^\]]*\]", "", spec)
        spec = spec.replace("===", "==", 1)
        collector.add_pypi_spec(spec, "runtime")


def _poetry_constraint_to_pep440(value: Any) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    text = str(value).strip()
    if not text or text in {"*", "latest"}:
        return None
    text = text.split("||")[0].strip()
    if text.startswith("^") or text.startswith("~"):
        body = text[1:]
        parts = [int(number) for number in re.findall(r"\d+", body)]
        if not parts:
            return None
        if text.startswith("^"):
            upper = _caret_upper(parts)
        elif len(parts) >= 2:
            upper = f"{parts[0]}.{parts[1] + 1}.0"
        else:
            upper = f"{parts[0] + 1}.0.0"
        return f">={body},<{upper}"
    if re.fullmatch(r"\d+(?:\.\d+){0,2}(?:\.\*)?", text):
        return f"=={text}" if text.endswith("*") else f"=={text}"
    return text.replace(" ", ",")


def _parse_pyproject(text: str, collector: _ManifestCollector) -> None:
    data = tomllib.loads(text.lstrip("\ufeff"))
    project = data.get("project") or {}
    if isinstance(project, dict):
        for spec in project.get("dependencies") or []:
            if isinstance(spec, str):
                collector.add_pypi_spec(_strip_pep508(spec), "runtime")
        extras = project.get("optional-dependencies") or {}
        if isinstance(extras, dict):
            for group, specs in extras.items():
                if not collector.include_dev and _dev_group(str(group)):
                    continue
                for spec in specs or []:
                    if isinstance(spec, str):
                        collector.add_pypi_spec(_strip_pep508(spec), "optional")

    poetry = (data.get("tool") or {}).get("poetry") if isinstance(data.get("tool"), dict) else None
    if isinstance(poetry, dict):
        _add_poetry_table(poetry.get("dependencies"), collector, "runtime")
        if collector.include_dev:
            _add_poetry_table(poetry.get("dev-dependencies"), collector, "dev")
        groups = poetry.get("group") or {}
        if isinstance(groups, dict):
            for group, block in groups.items():
                if not collector.include_dev and _dev_group(str(group)):
                    continue
                if isinstance(block, dict):
                    _add_poetry_table(block.get("dependencies"), collector, "dev")

    if not collector.items and not collector.skipped:
        collector.skip("pyproject.toml", "no PEP 621 or Poetry dependencies were found")


def _strip_pep508(spec: str) -> str:
    text = spec.strip()
    if ";" in text:
        text = text.split(";", 1)[0].strip()
    text = re.sub(r"\[[^\]]*\]", "", text)
    if " @ " in text:
        return text.split(" @ ", 1)[0].strip()
    return text


def _add_poetry_table(table: Any, collector: _ManifestCollector, scope: str) -> None:
    if not isinstance(table, dict):
        return
    for name, value in table.items():
        if str(name).strip().lower() == "python":
            continue
        if isinstance(value, Mapping):
            if value.get("git") or value.get("path") or value.get("url"):
                collector.skip(f"{name} = {value}", "Poetry dependency from git/path/url, not PyPI")
                continue
            version = _poetry_constraint_to_pep440(value.get("version"))
        else:
            version = _poetry_constraint_to_pep440(value)
        collector.add(str(name), version, scope, raw=f"{name} = {value}")


def _parse_cargo_toml(text: str, collector: _ManifestCollector) -> None:
    data = tomllib.loads(text.lstrip("\ufeff"))
    workspace = data.get("workspace") or {}
    workspace_dependencies = workspace.get("dependencies") if isinstance(workspace, dict) else None

    def add_table(table: Any, scope: str) -> None:
        if not isinstance(table, dict):
            return
        for name, value in table.items():
            if str(name).strip().lower() == "cargo" and isinstance(value, str):
                continue
            _add_cargo_dependency(name, value, scope, collector, workspace_dependencies)

    for section, scope in (
        ("dependencies", "runtime"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ):
        add_table(data.get(section), scope)

    targets = data.get("target")
    if isinstance(targets, dict):
        for block in targets.values():
            if not isinstance(block, dict):
                continue
            for section, scope in (
                ("dependencies", "runtime"),
                ("dev-dependencies", "dev"),
                ("build-dependencies", "build"),
            ):
                add_table(block.get(section), scope)


def _add_cargo_dependency(
    name: str,
    value: Any,
    scope: str,
    collector: _ManifestCollector,
    workspace_dependencies: Any,
) -> None:
    package_name = name
    version: str | None = None
    if isinstance(value, str):
        version = value
    elif isinstance(value, Mapping):
        package_name = str(value.get("package") or name)
        if value.get("version") is not None:
            version = str(value["version"])
        elif value.get("workspace") is True and isinstance(workspace_dependencies, Mapping):
            inherited = workspace_dependencies.get(name)
            if isinstance(inherited, Mapping):
                version = str(inherited.get("version") or "") or None
            elif isinstance(inherited, str):
                version = inherited
            if version:
                collector.add(package_name, version, scope, raw=f"{name} (workspace)")
            else:
                collector.skip(f"{name} = {value}", "workspace dependency without a version")
            return
    else:
        collector.skip(f"{name} = {value!r}", "unsupported Cargo dependency value")
        return

    if not version and isinstance(value, Mapping) and (value.get("git") or value.get("path") or value.get("url")):
        collector.skip(
            f"{name} = {value}",
            "Cargo dependency from git/path/url without a crates.io version",
        )
        return
    collector.add(package_name, version or None, scope, raw=f"{name} = {value}")


def _parse_go_mod(text: str, collector: _ManifestCollector) -> None:
    in_block = False
    for line in (text or "").splitlines():
        stripped = line.split("//", 1)[0].strip()
        comment = line.split("//", 1)[1].strip() if "//" in line else ""
        if not stripped:
            continue
        if re.match(r"^require\s*\(\s*$", stripped):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        if in_block:
            spec = stripped
        elif stripped.startswith("require "):
            spec = stripped[len("require "):].strip()
        else:
            continue
        parts = spec.replace('"', " ").split()
        if len(parts) < 2:
            collector.skip(line.strip(), "go.mod require without a version")
            continue
        module, version = parts[0], parts[1]
        scope = "indirect" if "indirect" in comment else "runtime"
        collector.add(module, version, scope, raw=f"{module} {version}")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_children(element: Any, name: str) -> list[Any]:
    return [child for child in element if _local_name(child.tag) == name]


def _xml_value(element: Any, name: str) -> str | None:
    for child in element:
        if _local_name(child.tag) == name and child.text and child.text.strip():
            return child.text.strip()
    return None


def _substitute_properties(value: str, properties: Mapping[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        return properties.get(key, match.group(0))

    return re.sub(r"\$\{([^}]+)\}", replace, value)


def _parse_pom(text: str, collector: _ManifestCollector) -> None:
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    properties: dict[str, str] = {}
    for block in _xml_children(root, "properties"):
        for child in block:
            if child.text and child.text.strip():
                properties[_local_name(child.tag)] = child.text.strip()
    for block in _xml_children(root, "parent"):
        for child in block:
            if child.text and child.text.strip():
                properties.setdefault(f"project.parent.{_local_name(child.tag)}", child.text.strip())

    dependencies: list[Any] = []
    for block in [child for child in root if _local_name(child.tag) == "dependencies"]:
        dependencies.extend(_xml_children(block, "dependency"))

    for dependency in dependencies:
        group = _xml_value(dependency, "groupId") or ""
        artifact = _xml_value(dependency, "artifactId") or ""
        version = _xml_value(dependency, "version")
        scope_value = (_xml_value(dependency, "scope") or "compile").lower()
        optional = (_xml_value(dependency, "optional") or "").lower() == "true"
        dep_type = (_xml_value(dependency, "type") or "jar").lower()
        group = _substitute_properties(group, properties)
        artifact = _substitute_properties(artifact, properties)
        version = _substitute_properties(version, properties) if version else None
        label = f"{group}:{artifact}:{version or ''}"
        if "${" in group or "${" in artifact:
            collector.skip(label, "unresolved Maven property in groupId/artifactId")
            continue
        if dep_type == "pom":
            collector.skip(label, "POM/BOM import, not an installable dependency")
            continue
        if scope_value in {"test", "provided", "system"}:
            dep_scope = "dev" if scope_value == "test" else "build"
        elif optional:
            dep_scope = "optional"
        else:
            dep_scope = "runtime"
        if version is None or "${" in version:
            collector.skip(label, "version is managed by a parent POM or property outside this file")
            continue
        collector.add(f"{group}:{artifact}", version, dep_scope, raw=label)


def _parse_gemfile(text: str, collector: _ManifestCollector) -> None:
    group_depth = 0
    for raw_line in _logical_lines(text):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^group\b.*\bdo\s*$", line):
            group_depth += 1
            continue
        if line == "end" and group_depth:
            group_depth -= 1
            continue
        match = re.match(r"^gem\s+([\"'])([^\"']+)\1(.*)$", line)
        if not match:
            continue
        name, rest = match.group(2), match.group(3)
        inline_group = re.search(r"group:\s*(?:\[|:)?\s*:?([A-Za-z_,:\s]+)", rest)
        scope = "dev" if group_depth or (
            inline_group and _dev_group(inline_group.group(1))
        ) else "runtime"
        if scope == "dev" and not collector.include_dev:
            continue
        if re.search(r"\b(?:git|github|gist|path|branch|ref|tag):", rest):
            collector.skip(f"{name}{rest}", "Gemfile dependency fetched from git/path, not rubygems.org")
            continue
        specs = [
            value
            for value in re.findall(r",\s*[\"']([^\"']+)[\"']", rest)
            if re.match(r"^[<>=~^!*\d]", value.strip())
        ]
        version = ", ".join(spec.strip() for spec in specs) or None
        collector.add(name, version, scope, raw=f"gem {name} {rest}".strip())


def _parse_composer_json(text: str, collector: _ManifestCollector) -> None:
    data = json.loads(text.lstrip("\ufeff"))
    if not isinstance(data, dict):
        raise ValueError("composer.json must contain a JSON object")
    for section, scope in (("require", "runtime"), ("require-dev", "dev")):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        if scope == "dev" and not collector.include_dev:
            continue
        for name, constraint in block.items():
            label = f"{name}: {constraint}"
            if not _NAME_RE["packagist"].match(str(name)):
                collector.skip(label, "platform requirement (php, ext-*, lib-*), not a Packagist package")
                continue
            if not isinstance(constraint, str):
                collector.skip(label, "constraint is not a string")
                continue
            value = constraint.strip()
            if value.startswith("dev-") or "dev-" in value.replace(" ", ""):
                collector.skip(label, "branch requirement (dev-*), which has no release to audit")
                continue
            collector.add(str(name), value or None, scope, raw=label)


def parse_manifest_text(
    text: str,
    manifest_format: str = "auto",
    include_dev: bool = True,
    *,
    source: str = "manifest_text",
    filename: str | None = None,
    url: str | None = None,
    requested_url: str | None = None,
) -> ManifestResult:
    """Parse a dependency manifest into auditable dependencies."""
    result = ManifestResult(
        source=source,
        requested_url=requested_url,
        url=url,
        size_bytes=len(text.encode("utf-8")) if isinstance(text, str) else 0,
    )
    body = (text or "").lstrip("\ufeff")
    if not body.strip():
        result.error = "the manifest is empty"
        return result

    requested = (manifest_format or "auto").strip()
    if requested.lower() in {"", "auto"}:
        detected = detect_manifest_format(body, filename=filename or url)
    else:
        detected = _MANIFEST_ALIASES.get(requested.lower(), requested)
        if detected not in MANIFEST_FORMATS:
            result.error = (
                f"unsupported manifest_format {requested!r} (use auto, "
                + ", ".join(MANIFEST_FORMATS)
                + ")"
            )
            return result
    if detected is None:
        result.error = "could not detect the manifest format; set manifest_format explicitly"
        return result
    result.format = detected

    collector = _ManifestCollector(MANIFEST_ECOSYSTEM[detected], include_dev)
    parser = {
        "package.json": _parse_package_json,
        "package-lock.json": _parse_package_lock,
        "requirements.txt": _parse_requirements,
        "pyproject.toml": _parse_pyproject,
        "Cargo.toml": _parse_cargo_toml,
        "go.mod": _parse_go_mod,
        "pom.xml": _parse_pom,
        "Gemfile": _parse_gemfile,
        "composer.json": _parse_composer_json,
    }[detected]

    try:
        parser(body, collector)
    except (ValueError, tomllib.TOMLDecodeError, ET.ParseError) as exc:
        result.error = f"could not parse {detected}: {type(exc).__name__}: {exc}"
        return result

    result.dependencies = list(collector.items.values())
    result.skipped = collector.skipped
    if not result.dependencies:
        result.warnings.append(
            f"no dependencies were read from the {detected}"
            + (" (see skipped entries)" if result.skipped else "")
        )
    return result


def merge_package_sources(
    packages_entries: Any,
    default_ecosystem: str = "pypi",
    manifests: Sequence[ManifestResult] = (),
) -> tuple[list[PackageRequest], list[InvalidEntry], list[str], list[ManifestResult]]:
    """Merge the explicit ``packages`` list with every manifest source.

    Duplicates are removed by ecosystem/name/version selector (first wins) and
    the whole set is capped at ``MAX_PACKAGES``.
    """
    requests, invalid, warnings = normalize_packages(
        [] if packages_entries is None else packages_entries, default_ecosystem
    )
    by_key = {request.key: request for request in requests}

    for manifest in manifests:
        origin = manifest.source
        if manifest.requested_url:
            origin = f"{manifest.source}:{manifest.requested_url}"
        for dependency in manifest.dependencies:
            request = PackageRequest(
                ecosystem=dependency.ecosystem,
                name=dependency.name,
                version=dependency.version,
                raw=dependency.raw,
                origin=origin,
                scope=dependency.scope,
            )
            existing = by_key.get(request.key)
            if existing is not None:
                warnings.append(
                    f"duplicate dependency skipped: {request.ecosystem}:{request.name}"
                    f"@{request.version or 'latest'} (already requested)"
                )
                continue
            by_key[request.key] = request
            requests.append(request)

    if len(requests) > MAX_PACKAGES:
        warnings.append(
            f"only the first {MAX_PACKAGES} packages were audited ({len(requests)} were provided)"
        )
        requests = requests[:MAX_PACKAGES]
        by_key = {request.key: request for request in requests}

    return requests, invalid, warnings, list(manifests)


def normalize_manifest_url(url: str) -> str:
    """Turn GitHub/GitLab ``blob`` pages into raw file URLs."""
    text = (url or "").strip()
    github = re.match(
        r"^https?://(?:www\.)?github\.com/([^/]+)/([^/]+)/blob/([^?#]+)", text, re.I
    )
    if github:
        return (
            "https://raw.githubusercontent.com/"
            f"{github.group(1)}/{github.group(2)}/{github.group(3)}"
        )
    gitlab = re.match(
        r"^https?://(?:www\.)?gitlab\.com/(.+?)/-/blob/([^?#]+)", text, re.I
    )
    if gitlab:
        return f"https://gitlab.com/{gitlab.group(1)}/-/raw/{gitlab.group(2)}"
    return text


def is_safe_manifest_url(url: str) -> tuple[bool, str | None]:
    """Reject non-HTTP and private/loopback/link-local targets (SSRF guard)."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return False, "only http and https URLs are allowed"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "the URL has no host"
    blocked_names = {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
    if host in blocked_names or host.endswith((".local", ".internal", ".localhost", ".home.arpa")):
        return False, "private, loopback and metadata hosts are not allowed"
    try:
        address = ip_address(host)
    except ValueError:
        return True, None
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
    ):
        return False, "private, loopback and link-local addresses are not allowed"
    return True, None


# ---------------------------------------------------------------------------
# licenses
# ---------------------------------------------------------------------------

_LICENSE_RULES: tuple[tuple[str, str], ...] = (
    # strong copyleft first, so "AGPL" never matches the "GPL" rule
    (r"\b(?:agpl|affero)\b", "copyleft_strong"),
    (r"\bsspl\b|server side public license", "copyleft_strong"),
    (r"\beupl\b|european union public licen[cs]e", "copyleft_strong"),
    (r"\bofl\b|open font licen[cs]e", "copyleft_weak"),
    (r"\bgpl-?2|\bgpl-?3|\bgplv[23]|\bgnu general public licen[cs]e\b(?!.*(?:lesser|library|classpath))",
     "copyleft_strong"),
    (r"\bgpl\b", "copyleft_strong"),
    (r"\blgpl\b|lesser general public license|library general public license", "copyleft_weak"),
    (r"\bmpl\b|mozilla public licen[cs]e", "copyleft_weak"),
    (r"\bepl\b|eclipse public licen[cs]e", "copyleft_weak"),
    (r"\bcddl\b|common development and distribution licen[cs]e", "copyleft_weak"),
    (r"\bcpl\b|common public licen[cs]e", "copyleft_weak"),
    (r"\bartistic\b", "copyleft_weak"),
    (r"\bms-pl\b|microsoft public licen[cs]e", "copyleft_weak"),
    # permissive
    (r"\bmit\b(?!.*\bgnu)", "permissive"),
    (r"\bmit-0\b", "permissive"),
    (r"\bapache\b", "permissive"),
    (r"\bbsd\b", "permissive"),
    (r"\bisc\b", "permissive"),
    (r"\b0bsd\b", "permissive"),
    (r"\bunlicense\b|\bthe unlicense\b", "permissive"),
    (r"\bcc0\b|public domain", "permissive"),
    (r"\bzlib\b", "permissive"),
    (r"\bpsf-2\.0\b|python software foundation", "permissive"),
    (r"\bblueoak\b", "permissive"),
    (r"\bwtfpl\b", "permissive"),
    (r"\bboost software licen[cs]e\b|\bbsl-1\.0\b", "permissive"),
    (r"\bnc\b|non-?commercial", "unknown"),
    (r"\bproprietary\b|\bcommercial\b|\ball rights reserved\b", "unknown"),
)

_LICENSE_CANONICAL = {
    "mit": "MIT",
    "mit-0": "MIT-0",
    "apache-2.0": "Apache-2.0",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "0bsd": "0BSD",
    "unlicense": "Unlicense",
    "cc0-1.0": "CC0-1.0",
    "zlib": "Zlib",
    "mpl-2.0": "MPL-2.0",
    "epl-2.0": "EPL-2.0",
    "epl-1.0": "EPL-1.0",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "gpl-2.0": "GPL-2.0",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0",
    "gpl-3.0-only": "GPL-3.0-only",
    "agpl-3.0": "AGPL-3.0",
    "agpl-3.0-only": "AGPL-3.0-only",
    "sspl-1.0": "SSPL-1.0",
    "python-2.0": "Python-2.0",
    "psf-2.0": "PSF-2.0",
}

_LICENSE_RISK = {
    "permissive": "low",
    "copyleft_weak": "medium",
    "copyleft_strong": "high",
    "unknown": "unknown",
}


@dataclass(slots=True)
class LicenseInfo:
    category: str = "unknown"
    spdx: str | None = None
    raw: str | None = None
    risk: str = "unknown"
    source: str | None = None
    note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "license": self.spdx or self.raw,
            "license_spdx": self.spdx,
            "license_category": self.category,
            "license_risk": self.risk,
            "license_source": self.source,
            "license_note": self.note,
        }


def _clean_license_text(raw: str) -> str:
    text = raw.strip()
    if len(text) > 400:
        # Some PyPI packages paste the whole license body into metadata.
        text = text[:400]
    text = re.sub(r"\s+", " ", text)
    return text


def classify_license(*candidates: Any) -> LicenseInfo:
    """Classify license metadata from PyPI (license text / expression /
    classifiers) or npm (SPDX string or object) into a risk category."""
    texts: list[tuple[str, str]] = []
    spdx: str | None = None
    notes: list[str] = []

    for candidate in candidates:
        if not candidate:
            continue
        values: list[str] = []
        source_hint = "text"
        if isinstance(candidate, str):
            values = [candidate]
        elif isinstance(candidate, Mapping):
            values = [str(v) for v in candidate.values() if isinstance(v, str)]
        elif isinstance(candidate, (list, tuple, set)):
            values = [str(v) for v in candidate if isinstance(v, str)]
            source_hint = "classifier"
        for value in values:
            value = value.strip()
            if not value:
                continue
            cleaned = _clean_license_text(value)
            if cleaned.upper() in {"UNKNOWN", "NONE", "NOASSERTION", ""}:
                continue
            try:
                canonical = canonicalize_license_expression(cleaned)
            except InvalidLicenseExpression:
                canonical = None
            if canonical:
                spdx = spdx or canonical
                # An OR expression with a permissive operand lets the user pick it.
                operands = [part.strip() for part in re.split(r"\s+OR\s+", canonical, flags=re.I)]
                if len(operands) > 1:
                    categories = [_classify_text(part) for part in operands]
                    if "permissive" in categories:
                        notes.append("dual-licensed, a permissive option is available")
                        return LicenseInfo(
                            category="permissive",
                            spdx=canonical,
                            raw=cleaned,
                            risk="low",
                            source="expression",
                            note="; ".join(notes),
                        )
                texts.append((canonical, "expression"))
                break
            texts.append((cleaned, source_hint))

    if not texts:
        return LicenseInfo(
            category="unknown",
            spdx=None,
            raw=None,
            risk="unknown",
            source=None,
            note="no license declared in the registry metadata",
        )

    categories = [_classify_text(text) for text, _ in texts]
    category = _most_restrictive(categories)
    source = texts[0][1]
    raw = texts[0][0]
    if spdx is None and category != "unknown":
        spdx = _LICENSE_CANONICAL.get(raw.lower()) or _spdx_from_text(raw)
    if category == "unknown":
        notes.append("license string not recognized; review the license file manually")
    return LicenseInfo(
        category=category,
        spdx=spdx or (raw if source == "expression" else None),
        raw=raw,
        risk=_LICENSE_RISK[category],
        source=source,
        note="; ".join(notes) or None,
    )


def _spdx_from_text(text: str) -> str | None:
    """Map human license names (PyPI classifiers, license headers) to SPDX."""
    lowered = re.sub(r"^license\s*::\s*", "", text.strip(), flags=re.I).lower()
    lowered = re.sub(r"^osi approved\s*::\s*", "", lowered)
    rules: tuple[tuple[str, str], ...] = (
        (r"affero|\bagpl", "AGPL-3.0-only"),
        (r"lesser general public|\blgpl", "LGPL-3.0-only"),
        (r"general public licen[cs]e.*v?3|\bgpl-?3|gplv3", "GPL-3.0-only"),
        (r"general public licen[cs]e.*v?2|\bgpl-?2|gplv2", "GPL-2.0-only"),
        (r"mozilla", "MPL-2.0"),
        (r"eclipse", "EPL-2.0"),
        (r"apache", "Apache-2.0"),
        (r"\bmit\b", "MIT"),
        (r"bsd 2|simplified bsd", "BSD-2-Clause"),
        (r"bsd 3|new bsd|modified bsd", "BSD-3-Clause"),
        (r"\bisc\b", "ISC"),
        (r"cc0|public domain", "CC0-1.0"),
        (r"unlicense", "Unlicense"),
        (r"zlib", "Zlib"),
    )
    for pattern, spdx in rules:
        if re.search(pattern, lowered):
            return spdx
    return None


def _classify_text(text: str) -> str:
    lowered = text.lower()
    for pattern, category in _LICENSE_RULES:
        if re.search(pattern, lowered):
            # "MIT AND GPL" style expressions must take the stricter branch.
            if category == "permissive" and re.search(r"\band\b", lowered):
                other = [
                    _classify_text(part)
                    for part in re.split(r"\s+and\s+", lowered)
                    if part.strip()
                ]
                return _most_restrictive(other)
            return category
    return "unknown"


def _most_restrictive(categories: Sequence[str]) -> str:
    rank = {"unknown": 0, "permissive": 1, "copyleft_weak": 2, "copyleft_strong": 3}
    return max(categories, key=lambda category: rank.get(category, 0)) if categories else "unknown"


# ---------------------------------------------------------------------------
# CVSS
# ---------------------------------------------------------------------------


def cvss3_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.x base score from its vector (no third-party lib)."""
    if not vector or not vector.upper().startswith("CVSS:3"):
        return None
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        key, _, value = part.partition(":")
        metrics[key.upper()] = value.upper()

    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(metrics.get("AV", ""))
    ac = {"L": 0.77, "H": 0.44}.get(metrics.get("AC", ""))
    ui = {"N": 0.85, "R": 0.62}.get(metrics.get("UI", ""))
    scope = metrics.get("S", "U")
    pr_table = (
        {"N": 0.85, "L": 0.68, "H": 0.5} if scope == "C" else {"N": 0.85, "L": 0.62, "H": 0.27}
    )
    pr = pr_table.get(metrics.get("PR", ""))
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    c = cia.get(metrics.get("C", ""))
    i = cia.get(metrics.get("I", ""))
    a = cia.get(metrics.get("A", ""))
    if None in (av, ac, ui, pr, c, i, a):
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "C":
        score = min(1.08 * (impact + exploitability), 10)
    else:
        score = min(impact + exploitability, 10)
    return math.ceil(score * 10) / 10


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class HttpConfig:
    connect_timeout: float = 8.0
    read_timeout: float = 20.0
    short_read_timeout: float = 8.0
    attempts: int = 3
    backoff_base: float = 0.4
    max_retry_wait: float = 5.0
    max_connections: int = 8
    # crates.io asks clients to stay at or below one request per second.
    crates_min_interval: float = 1.0
    max_document_bytes: int = MAX_MANIFEST_BYTES


@dataclass(slots=True)
class HttpResult:
    status: str  # ok | not_found | error | rate_limited | timeout
    http_status: int | None = None
    data: Any = None
    url: str | None = None
    error: str | None = None
    elapsed_ms: int = 0
    attempts: int = 0

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def _retry_after_seconds(response: httpx.Response, cap: float) -> float | None:
    value = response.headers.get("retry-after")
    if not value:
        return None
    try:
        return min(max(float(value), 0.0), cap)
    except ValueError:
        return None


class HttpClient:
    """Small async JSON client with retries, timeouts and a concurrency cap."""

    def __init__(
        self,
        config: HttpConfig | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        user_agent: str = USER_AGENT,
        github_token: str | None = None,
    ) -> None:
        self.config = config or HttpConfig()
        self._transport = transport
        self._sleep = sleep
        self._user_agent = user_agent
        self._github_token = github_token
        self._client: httpx.AsyncClient | None = None
        self._semaphore = asyncio.Semaphore(self.config.max_connections)
        self._throttle_lock = asyncio.Lock()
        self._throttle_until = 0.0

    async def __aenter__(self) -> HttpClient:
        self._client = httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(
                self.config.read_timeout,
                connect=self.config.connect_timeout,
            ),
            follow_redirects=True,
            headers={
                "User-Agent": self._user_agent,
                "Accept": "application/json",
            },
            limits=httpx.Limits(
                max_connections=self.config.max_connections * 2,
                max_keepalive_connections=self.config.max_connections,
            ),
        )
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @property
    def has_github_token(self) -> bool:
        return bool(self._github_token)

    def _headers(
        self, extra: Mapping[str, str] | None, *, github: bool, anonymous: bool = False
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        if github:
            headers.update(
                {
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                }
            )
            if self._github_token and not anonymous:
                headers["Authorization"] = f"Bearer {self._github_token}"
        if extra:
            headers.update(extra)
        return headers

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        json_body: Any = None,
        extra_headers: Mapping[str, str] | None = None,
        github: bool = False,
        anonymous: bool = False,
        short_timeout: bool = False,
        attempts: int | None = None,
    ) -> HttpResult:
        return await self._request(
            method,
            url,
            json_body=json_body,
            extra_headers=extra_headers,
            github=github,
            anonymous=anonymous,
            short_timeout=short_timeout,
            attempts=attempts,
            parse="json",
        )

    async def request_text(
        self,
        method: str,
        url: str,
        *,
        extra_headers: Mapping[str, str] | None = None,
        short_timeout: bool = False,
        attempts: int | None = None,
    ) -> HttpResult:
        """Fetch a plain-text document (XML, TOML, go.mod, @v/list)."""
        headers: dict[str, str] = {"Accept": "*/*"}
        if extra_headers:
            headers.update(extra_headers)
        return await self._request(
            method,
            url,
            extra_headers=headers,
            short_timeout=short_timeout,
            attempts=attempts,
            parse="text",
        )

    async def _throttle(self, url: str) -> None:
        host = urlparse(url).netloc.lower()
        interval = self.config.crates_min_interval if host.endswith("crates.io") else 0.0
        if interval <= 0:
            return
        async with self._throttle_lock:
            wait = self._throttle_until - time.monotonic()
            if wait > 0:
                await self._sleep(wait)
            self._throttle_until = time.monotonic() + interval

    async def _request(
        self,
        method: str,
        url: str,
        *,
        json_body: Any = None,
        extra_headers: Mapping[str, str] | None = None,
        github: bool = False,
        anonymous: bool = False,
        short_timeout: bool = False,
        attempts: int | None = None,
        parse: str = "json",
    ) -> HttpResult:
        if self._client is None:
            raise RuntimeError("HttpClient must be used as an async context manager")
        max_attempts = attempts or self.config.attempts
        timeout = (
            httpx.Timeout(
                self.config.short_read_timeout, connect=self.config.connect_timeout
            )
            if short_timeout
            else None
        )
        started = time.monotonic()
        last: HttpResult | None = None

        for attempt in range(1, max_attempts + 1):
            async with self._semaphore:
                await self._throttle(url)
                try:
                    response = await self._client.request(
                        method,
                        url,
                        json=json_body,
                        headers=self._headers(extra_headers, github=github, anonymous=anonymous),
                        timeout=timeout,
                    )
                except httpx.TimeoutException as exc:
                    last = HttpResult(
                        status="timeout",
                        url=url,
                        error=f"{type(exc).__name__}: {exc}" if str(exc) else "timed out",
                        attempts=attempt,
                    )
                except httpx.HTTPError as exc:
                    last = HttpResult(
                        status="error",
                        url=url,
                        error=f"{type(exc).__name__}: {exc}",
                        attempts=attempt,
                    )
                else:
                    status_code = response.status_code
                    elapsed = int((time.monotonic() - started) * 1000)
                    if status_code == 200:
                        if parse == "text" and len(response.content) > self.config.max_document_bytes:
                            return HttpResult(
                                status="error",
                                http_status=status_code,
                                url=url,
                                error=(
                                    "response is larger than "
                                    f"{self.config.max_document_bytes} bytes"
                                ),
                                elapsed_ms=elapsed,
                                attempts=attempt,
                            )
                        if parse == "text":
                            return HttpResult(
                                status="ok",
                                http_status=status_code,
                                data=response.text,
                                url=url,
                                elapsed_ms=elapsed,
                                attempts=attempt,
                            )
                        try:
                            payload = response.json()
                        except ValueError as exc:
                            return HttpResult(
                                status="error",
                                http_status=status_code,
                                url=url,
                                error=f"invalid JSON: {exc}",
                                elapsed_ms=elapsed,
                                attempts=attempt,
                            )
                        return HttpResult(
                            status="ok",
                            http_status=status_code,
                            data=payload,
                            url=url,
                            elapsed_ms=elapsed,
                            attempts=attempt,
                        )
                    if status_code == 404:
                        return HttpResult(
                            status="not_found",
                            http_status=404,
                            url=url,
                            error="not found",
                            elapsed_ms=elapsed,
                            attempts=attempt,
                        )
                    if status_code in (403, 429):
                        limited = status_code == 429 or (
                            response.headers.get("x-ratelimit-remaining") == "0"
                        )
                        last = HttpResult(
                            status="rate_limited" if limited else "error",
                            http_status=status_code,
                            url=url,
                            error=f"HTTP {status_code}",
                            elapsed_ms=elapsed,
                            attempts=attempt,
                        )
                        if status_code == 403 and not limited:
                            return last
                    elif status_code >= 500 or status_code in (408, 425):
                        last = HttpResult(
                            status="error",
                            http_status=status_code,
                            url=url,
                            error=f"HTTP {status_code}",
                            elapsed_ms=elapsed,
                            attempts=attempt,
                        )
                    else:
                        return HttpResult(
                            status="error",
                            http_status=status_code,
                            url=url,
                            error=f"HTTP {status_code}",
                            elapsed_ms=elapsed,
                            attempts=attempt,
                        )
                    if attempt == max_attempts:
                        break
                    wait = _retry_after_seconds(response, self.config.max_retry_wait)
                    if wait is None:
                        wait = self.config.backoff_base * (2 ** (attempt - 1))
                        wait += random.uniform(0, 0.2)
                    await self._sleep(wait)
                    continue

            if attempt == max_attempts:
                break
            wait = self.config.backoff_base * (2 ** (attempt - 1)) + random.uniform(0, 0.2)
            await self._sleep(wait)

        assert last is not None
        last.elapsed_ms = int((time.monotonic() - started) * 1000)
        return last


# ---------------------------------------------------------------------------
# registry metadata
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class PackageMetadata:
    ecosystem: str
    name: str  # canonical name as published
    latest_version: str | None
    versions: list[str]
    first_release_at: datetime | None = None
    latest_release_at: datetime | None = None
    release_times: dict[str, datetime] = field(default_factory=dict)
    yanked_versions: set[str] = field(default_factory=set)
    license_expression: str | None = None
    license_raw: str | None = None
    license_classifiers: list[str] = field(default_factory=list)
    summary: str | None = None
    homepage: str | None = None
    project_urls: dict[str, str] = field(default_factory=dict)
    repository_url: str | None = None
    deprecated: str | None = None
    dist_tags: dict[str, str] = field(default_factory=dict)
    version_licenses: dict[str, str] = field(default_factory=dict)
    total_downloads: int | None = None
    recent_downloads: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def registry_url(self) -> str:
        return registry_page_url(self.ecosystem, self.name)


def registry_page_url(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return f"https://pypi.org/project/{name}/"
    if ecosystem == "npm":
        return f"https://www.npmjs.com/package/{name}"
    if ecosystem == "cargo":
        return f"https://crates.io/crates/{name}"
    if ecosystem == "go":
        return f"https://pkg.go.dev/{name}"
    if ecosystem == "maven":
        group, _, artifact = name.partition(":")
        return f"https://central.sonatype.com/artifact/{group}/{artifact}"
    if ecosystem == "rubygems":
        return f"https://rubygems.org/gems/{name}"
    if ecosystem == "packagist":
        return f"https://packagist.org/packages/{name}"
    if ecosystem == "nuget":
        return f"https://www.nuget.org/packages/{name}"
    return f"https://www.google.com/search?q={quote(name)}+package"


def parse_pypi_payload(name: str, payload: Mapping[str, Any]) -> PackageMetadata:
    info = payload.get("info") or {}
    releases = payload.get("releases") or {}
    versions: list[str] = []
    release_times: dict[str, datetime] = {}
    yanked_versions: set[str] = set()
    first_release: datetime | None = None

    for version, files in releases.items():
        versions.append(version)
        files = files or []
        times = [
            parse_datetime(file.get("upload_time_iso_8601") or file.get("upload_time"))
            for file in files
            if isinstance(file, Mapping)
        ]
        times = [moment for moment in times if moment is not None]
        if times:
            release_times[version] = max(times)
            earliest = min(times)
            if first_release is None or earliest < first_release:
                first_release = earliest
        if files and all(bool(file.get("yanked")) for file in files if isinstance(file, Mapping)):
            yanked_versions.add(version)

    latest = info.get("version")
    latest_release = release_times.get(latest) if latest else None
    classifiers = [c for c in (info.get("classifiers") or []) if isinstance(c, str)]
    license_classifiers = [c for c in classifiers if c.startswith("License ::")]
    if latest_release is None and release_times:
        latest_release = max(release_times.values())

    return PackageMetadata(
        ecosystem="pypi",
        name=info.get("name") or name,
        latest_version=latest,
        versions=versions,
        first_release_at=first_release,
        latest_release_at=latest_release,
        release_times=release_times,
        yanked_versions=yanked_versions,
        license_expression=info.get("license_expression") or None,
        license_raw=info.get("license") or None,
        license_classifiers=license_classifiers,
        summary=(info.get("summary") or None),
        homepage=(info.get("home_page") or None),
        project_urls={
            str(k): str(v)
            for k, v in (info.get("project_urls") or {}).items()
            if isinstance(v, str)
        },
        repository_url=_first_github_url(info.get("project_urls") or {})
        or _first_github_url({"home_page": info.get("home_page")}),
    )


def parse_npm_payload(name: str, payload: Mapping[str, Any]) -> PackageMetadata:
    dist_tags = {str(k): str(v) for k, v in (payload.get("dist-tags") or {}).items()}
    latest = dist_tags.get("latest")
    versions_map = payload.get("versions") or {}
    versions = list(versions_map.keys())
    time_map = payload.get("time") or {}
    release_times: dict[str, datetime] = {}
    for version in versions:
        moment = parse_datetime(time_map.get(version))
        if moment:
            release_times[version] = moment
    latest_release = parse_datetime(time_map.get("modified")) or (
        release_times.get(latest) if latest else None
    )
    latest_doc = versions_map.get(latest) or {}
    deprecated = latest_doc.get("deprecated") if isinstance(latest_doc, Mapping) else None
    repository = payload.get("repository") or (
        latest_doc.get("repository") if isinstance(latest_doc, Mapping) else None
    )
    repository_url = _repository_url(repository)
    license_value = latest_doc.get("license") if isinstance(latest_doc, Mapping) else None
    license_raw: str | None = None
    if isinstance(license_value, str):
        license_raw = license_value
    elif isinstance(license_value, Mapping):
        license_raw = str(license_value.get("type") or "") or None

    return PackageMetadata(
        ecosystem="npm",
        name=payload.get("name") or name,
        latest_version=latest,
        versions=versions,
        first_release_at=parse_datetime(time_map.get("created")),
        latest_release_at=latest_release,
        release_times=release_times,
        license_raw=license_raw,
        summary=(payload.get("description") or None),
        homepage=(payload.get("homepage") or None),
        project_urls={"repository": repository_url} if repository_url else {},
        repository_url=repository_url,
        deprecated=str(deprecated) if deprecated else None,
        dist_tags=dist_tags,
    )


def _repository_url(value: Any) -> str | None:
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, Mapping):
        url = value.get("url")
        return str(url).strip() if url else None
    return None


def _first_github_url(urls: Mapping[str, Any]) -> str | None:
    for value in urls.values():
        if isinstance(value, str) and re.search(r"github\.com[/:]", value, re.I):
            return value
    return None


def parse_github_repo(url: str | None) -> tuple[str, str] | None:
    """Extract ``(owner, repo)`` from the many repository URL spellings."""
    if not url:
        return None
    text = url.strip()
    if text.startswith("git+"):
        text = text[4:]
    if text.startswith("github:"):
        text = "https://github.com/" + text[len("github:"):]
    if text.startswith("git@github.com:"):
        text = "https://github.com/" + text.split(":", 1)[1]
    if text.startswith("ssh://git@github.com/"):
        text = "https://github.com/" + text.split("github.com/", 1)[1]
    if re.match(r"^[\w.-]+/[\w.-]+$", text):
        text = "https://github.com/" + text
    parsed = urlparse(text)
    if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        return None
    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        return None
    owner = parts[0]
    repo = re.sub(r"\.git$", "", parts[1])
    if not re.match(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$", owner):
        return None
    if not re.match(r"^[A-Za-z0-9._-]{1,100}$", repo):
        return None
    return owner, repo


# ---------------------------------------------------------------------------
# crates.io
# ---------------------------------------------------------------------------


def parse_cargo_payload(name: str, payload: Mapping[str, Any]) -> PackageMetadata:
    crate = payload.get("crate") or {}
    versions: list[str] = []
    release_times: dict[str, datetime] = {}
    yanked: set[str] = set()
    licenses: dict[str, str] = {}

    for entry in payload.get("versions") or []:
        if not isinstance(entry, Mapping):
            continue
        number = entry.get("num")
        if not number:
            continue
        number = str(number)
        if number not in versions:
            versions.append(number)
        moment = parse_datetime(entry.get("created_at"))
        if moment:
            release_times[number] = moment
        if entry.get("yanked"):
            yanked.add(number)
        license_text = entry.get("license")
        if isinstance(license_text, str) and license_text.strip():
            licenses[number] = license_text.strip()

    latest = (
        crate.get("max_stable_version")
        or crate.get("max_version")
        or crate.get("newest_version")
        or crate.get("default_version")
    )
    first_release = (
        min(release_times.values()) if release_times else parse_datetime(crate.get("created_at"))
    )
    latest_release = release_times.get(latest) if latest else None
    if latest_release is None and release_times:
        latest_release = max(release_times.values())
    repository = crate.get("repository")
    return PackageMetadata(
        ecosystem="cargo",
        name=str(crate.get("name") or name),
        latest_version=latest,
        versions=versions,
        first_release_at=first_release,
        latest_release_at=latest_release,
        release_times=release_times,
        yanked_versions=yanked,
        license_raw=licenses.get(latest) or next(iter(licenses.values()), None),
        version_licenses=licenses,
        summary=crate.get("description") or None,
        homepage=crate.get("homepage") or None,
        project_urls={"repository": str(repository)} if repository else {},
        repository_url=str(repository) if repository else None,
        deprecated=(
            "the whole crate is yanked on crates.io" if crate.get("yanked") else None
        ),
        total_downloads=crate.get("downloads") if isinstance(crate.get("downloads"), int) else None,
        recent_downloads=crate.get("recent_downloads")
        if isinstance(crate.get("recent_downloads"), int)
        else None,
        extra={"num_versions": crate.get("num_versions")},
    )


def parse_cargo_version_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    version = payload.get("version") or {}
    return {
        "num": str(version.get("num") or "") or None,
        "license": version.get("license") or None,
        "created_at": parse_datetime(version.get("created_at")),
        "yanked": bool(version.get("yanked")),
        "repository": version.get("repository") or None,
    }


# ---------------------------------------------------------------------------
# Go module proxy
# ---------------------------------------------------------------------------


def escape_go_module_path(value: str) -> str:
    """Uppercase letters become ``!`` + lowercase, per the Go module proxy spec."""
    out: list[str] = []
    for char in value:
        out.append("!" + char.lower() if char.isupper() else char)
    return "".join(out)


def parse_go_version_list(text: str) -> list[str]:
    versions: list[str] = []
    for line in (text or "").splitlines():
        value = line.strip()
        if value and not value.startswith("#") and value not in versions:
            versions.append(value)
    return versions


def parse_go_info(payload: Any) -> tuple[str | None, datetime | None]:
    if not isinstance(payload, Mapping):
        return None, None
    return (
        str(payload.get("Version") or "") or None,
        parse_datetime(payload.get("Time")),
    )


def go_repository_url(module: str) -> str | None:
    """Best-effort source repository for a module path (GitHub is preferred so
    the repository signals and license work)."""
    parts = module.strip("/").split("/")
    if len(parts) >= 3 and parts[0].lower() in {"github.com", "gitlab.com"}:
        return f"https://{parts[0].lower()}/{parts[1]}/{parts[2]}"
    if module.startswith("golang.org/x/") and len(parts) >= 3:
        return f"https://github.com/golang/{parts[-1]}"
    match = re.match(r"^gopkg\.in/([^./]+)(?:\.v\d+)?$", module)
    if match:
        return f"https://github.com/go-{match.group(1)}/{match.group(1)}"
    return None


def parse_go_module(
    module: str,
    versions: Sequence[str],
    latest_version: str | None,
    latest_release_at: datetime | None,
    release_times: Mapping[str, datetime],
) -> PackageMetadata:
    times = dict(release_times)
    first_release = min(times.values()) if times else None
    return PackageMetadata(
        ecosystem="go",
        name=module,
        latest_version=latest_version,
        versions=list(versions),
        first_release_at=first_release,
        latest_release_at=latest_release_at or (max(times.values()) if times else None),
        release_times=times,
        repository_url=go_repository_url(module),
        summary=f"Go module {module}",
    )


# ---------------------------------------------------------------------------
# Maven Central
# ---------------------------------------------------------------------------


def parse_maven_metadata(text: str) -> dict[str, Any]:
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    versions: list[str] = []
    latest: str | None = None
    release: str | None = None
    last_updated: datetime | None = None
    for child in root:
        if _local_name(child.tag) != "versioning":
            continue
        for item in child:
            tag = _local_name(item.tag)
            if tag == "latest" and item.text:
                latest = item.text.strip()
            elif tag == "release" and item.text:
                release = item.text.strip()
            elif tag == "lastUpdated" and item.text:
                last_updated = parse_datetime(item.text.strip())
            elif tag == "versions":
                for version in item:
                    if version.text and version.text.strip():
                        versions.append(version.text.strip())
    return {
        "versions": versions,
        "latest": latest,
        "release": release,
        "last_updated": last_updated,
    }


def parse_pom_metadata(text: str) -> dict[str, Any]:
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    meta: dict[str, Any] = {
        "name": None,
        "description": None,
        "url": None,
        "licenses": [],
        "scm_url": None,
        "parent": None,
    }
    for child in root:
        tag = _local_name(child.tag)
        if tag == "name" and child.text:
            meta["name"] = child.text.strip()
        elif tag == "description" and child.text:
            meta["description"] = child.text.strip()
        elif tag == "url" and child.text:
            meta["url"] = child.text.strip()
        elif tag == "licenses":
            for license_element in child:
                name = _xml_value(license_element, "name")
                if name:
                    meta["licenses"].append(name)
        elif tag == "scm":
            meta["scm_url"] = _xml_value(child, "url") or _xml_value(child, "connection")
        elif tag == "parent":
            meta["parent"] = {
                "group": _xml_value(child, "groupId"),
                "artifact": _xml_value(child, "artifactId"),
                "version": _xml_value(child, "version"),
            }
    return meta


def maven_pom_url(group: str, artifact: str, version: str) -> str:
    group_path = group.replace(".", "/")
    return (
        "https://repo1.maven.org/maven2/"
        f"{group_path}/{artifact}/{version}/{artifact}-{version}.pom"
    )


def maven_search_url(group: str, artifact: str) -> str:
    return (
        "https://search.maven.org/solrsearch/select?q="
        + quote(f"g:{group} AND a:{artifact}")
        + "&rows=1&wt=json"
    )


def scm_repository_url(value: str | None) -> str | None:
    """Turn ``scm:git:git://github.com/o/r.git`` and friends into an https URL."""
    if not value:
        return None
    text = value.strip()
    for prefix in ("scm:git:", "scm:svn:", "scm:"):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    text = text.strip()
    if text.startswith("git@"):
        host, _, path = text[4:].partition(":")
        text = f"https://{host}/{path}"
    if text.startswith("git://"):
        text = "https://" + text[len("git://"):]
    if text.startswith("ssh://"):
        text = "https://" + text[len("ssh://"):].split("@")[-1]
    text = re.sub(r"\.git$", "", text)
    if not text.startswith("http"):
        return None
    return text


# ---------------------------------------------------------------------------
# RubyGems
# ---------------------------------------------------------------------------


def parse_rubygems_payload(
    name: str,
    gem_payload: Mapping[str, Any],
    versions_payload: Sequence[Any],
) -> PackageMetadata:
    gem = gem_payload or {}
    versions: list[str] = []
    release_times: dict[str, datetime] = {}
    licenses: dict[str, str] = {}
    for entry in versions_payload or []:
        if not isinstance(entry, Mapping):
            continue
        number = entry.get("number")
        if not number:
            continue
        number = str(number)
        if number not in versions:
            versions.append(number)
        moment = parse_datetime(entry.get("created_at"))
        if moment and (number not in release_times or moment < release_times[number]):
            release_times[number] = moment
        license_value = entry.get("licenses")
        if isinstance(license_value, list) and license_value:
            licenses.setdefault(number, " OR ".join(str(item) for item in license_value))

    latest = str(gem.get("version") or "") or (versions[0] if versions else None)
    first_release = min(release_times.values()) if release_times else None
    latest_release = release_times.get(latest) if latest else None
    if latest_release is None and release_times:
        latest_release = max(release_times.values())
    license_list = gem.get("licenses") or []
    metadata = gem.get("metadata") or {}
    source_uri = gem.get("source_code_uri") or (
        metadata.get("source_code_uri") if isinstance(metadata, Mapping) else None
    )
    repository = parse_github_repo(str(source_uri)) if source_uri else None
    repository_url = f"https://github.com/{repository[0]}/{repository[1]}" if repository else (
        str(source_uri) if source_uri else None
    )
    return PackageMetadata(
        ecosystem="rubygems",
        name=str(gem.get("name") or name),
        latest_version=latest,
        versions=versions,
        first_release_at=first_release,
        latest_release_at=latest_release,
        release_times=release_times,
        license_raw=(" OR ".join(str(item) for item in license_list) if license_list else None),
        version_licenses=licenses,
        summary=gem.get("info") or None,
        homepage=gem.get("homepage_uri") or None,
        project_urls={"source": repository_url} if repository_url else {},
        repository_url=repository_url,
        total_downloads=gem.get("downloads") if isinstance(gem.get("downloads"), int) else None,
        extra={"version_downloads": gem.get("version_downloads")},
    )


# ---------------------------------------------------------------------------
# Packagist
# ---------------------------------------------------------------------------


def parse_packagist_payload(
    name: str,
    p2_payload: Mapping[str, Any],
    package_payload: Mapping[str, Any],
) -> PackageMetadata:
    entries: list[Any] = []
    packages = (p2_payload or {}).get("packages") or {}
    if isinstance(packages, Mapping):
        for key, value in packages.items():
            if str(key).lower() == name.lower():
                entries = list(value or [])
                break

    # composer p2 is minified: an entry only carries fields that changed.
    merged: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        current = {**current, **entry}
        merged.append(current)

    versions: list[str] = []
    release_times: dict[str, datetime] = {}
    licenses: dict[str, str] = {}
    repository: str | None = None
    for entry in merged:
        version = str(entry.get("version") or "")
        if version.startswith("v") and version[1:2].isdigit():
            # Composer keeps the tag spelling (v8.2.1); OSV and composer.json use 8.2.1.
            version = version[1:]
        if not version or version.startswith("dev-"):
            continue
        if version not in versions:
            versions.append(version)
        moment = parse_datetime(entry.get("time") or entry.get("published-time"))
        if moment:
            release_times[version] = moment
        license_value = entry.get("license")
        if isinstance(license_value, list) and license_value:
            licenses.setdefault(version, " OR ".join(str(item) for item in license_value))
        elif isinstance(license_value, str) and license_value:
            licenses.setdefault(version, license_value)
        if repository is None:
            source = entry.get("source")
            if isinstance(source, Mapping) and source.get("url"):
                repository = str(source["url"])

    package = (package_payload or {}).get("package") or {}
    downloads = package.get("downloads") or {}
    monthly = downloads.get("monthly") if isinstance(downloads, Mapping) else None
    latest = versions[0] if versions else None
    if versions:
        parsed = [(LooseVersion.parse(version), version) for version in versions]
        parsed = [(item, version) for item, version in parsed if item is not None]
        if parsed:
            latest = max(parsed, key=lambda item: item[0])[1]
    first_release = parse_datetime(package.get("time")) or (
        min(release_times.values()) if release_times else None
    )
    latest_release = release_times.get(latest) if latest else None
    if latest_release is None and release_times:
        latest_release = max(release_times.values())
    abandoned = package.get("abandoned")
    deprecated = None
    if abandoned:
        deprecated = (
            f"abandoned; use {abandoned} instead" if isinstance(abandoned, str) else "abandoned by its maintainer"
        )
    repository_url = str(package.get("repository") or repository or "") or None
    if repository_url:
        repository_url = re.sub(r"\.git$", "", repository_url)
    weekly = int(round(monthly / 30 * 7)) if isinstance(monthly, (int, float)) and monthly > 0 else None
    return PackageMetadata(
        ecosystem="packagist",
        name=str(package.get("name") or name),
        latest_version=latest,
        versions=versions,
        first_release_at=first_release,
        latest_release_at=latest_release,
        release_times=release_times,
        license_raw=licenses.get(latest or "") or next(iter(licenses.values()), None),
        version_licenses=licenses,
        summary=package.get("description") or None,
        homepage=str(package.get("repository") or "") or None,
        project_urls={"repository": repository_url} if repository_url else {},
        repository_url=repository_url,
        deprecated=deprecated,
        total_downloads=downloads.get("total")
        if isinstance(downloads, Mapping) and isinstance(downloads.get("total"), int)
        else None,
        recent_downloads=weekly,
        extra={
            "github_stars": package.get("github_stars"),
            "favers": package.get("favers"),
            "monthly_downloads": monthly,
        },
    )


# ---------------------------------------------------------------------------
# NuGet
# ---------------------------------------------------------------------------


def nuget_registration_entries(
    index: Mapping[str, Any] | None,
) -> tuple[list[Mapping[str, Any]], list[str]]:
    entries: list[Mapping[str, Any]] = []
    pending: list[str] = []
    for page in (index or {}).get("items") or []:
        if not isinstance(page, Mapping):
            continue
        inline = page.get("items")
        if isinstance(inline, list):
            for item in inline:
                catalog = (item or {}).get("catalogEntry") if isinstance(item, Mapping) else None
                if isinstance(catalog, Mapping):
                    entries.append(catalog)
        elif page.get("@id"):
            pending.append(str(page["@id"]))
    return entries, pending


def parse_nuget_payload(
    name: str,
    search_payload: Mapping[str, Any],
    catalog_entries: Sequence[Mapping[str, Any]],
    nuspec: Mapping[str, Any] | None = None,
    flat_versions: Sequence[str] | None = None,
) -> PackageMetadata:
    data = (search_payload or {}).get("data") or []
    item = data[0] if data and isinstance(data[0], Mapping) else {}
    versions: list[str] = []
    release_times: dict[str, datetime] = {}
    licenses: dict[str, str] = {}
    deprecated: str | None = None

    for catalog in catalog_entries:
        version = str(catalog.get("version") or "")
        if not version:
            continue
        if version not in versions:
            versions.append(version)
        moment = parse_datetime(catalog.get("published"))
        if moment and moment.year >= 2000:
            release_times[version] = moment
        expression = catalog.get("licenseExpression")
        if expression:
            licenses[version] = str(expression)
        deprecation = catalog.get("deprecation")
        if isinstance(deprecation, Mapping):
            alternate = deprecation.get("alternatePackage") or {}
            target = alternate.get("id") if isinstance(alternate, Mapping) else None
            deprecated = (
                f"deprecated; use {target} instead" if target else "deprecated by its publisher"
            )

    if flat_versions:
        versions = [str(version) for version in flat_versions]
    elif not versions:
        for entry in item.get("versions") or []:
            if isinstance(entry, Mapping) and entry.get("version"):
                versions.append(str(entry["version"]))

    latest = str(item.get("version") or "") or None
    if versions:
        stable = [version for version in versions if not is_prerelease_version(version)]
        pool = [(LooseVersion.parse(version), version) for version in (stable or versions)]
        pool = [(parsed, version) for parsed, version in pool if parsed is not None]
        if pool:
            latest = max(pool, key=lambda entry: entry[0])[1]

    nuspec = nuspec or {}
    license_value = nuspec.get("license") or licenses.get(latest or "")
    repository_url = nuspec.get("repository") or None
    first_release = min(release_times.values()) if release_times else None
    latest_release = release_times.get(latest) if latest else None
    if latest_release is None and release_times:
        latest_release = max(release_times.values())
    return PackageMetadata(
        ecosystem="nuget",
        name=str(item.get("id") or name),
        latest_version=latest,
        versions=versions,
        first_release_at=first_release,
        latest_release_at=latest_release,
        release_times=release_times,
        license_expression=license_value if license_value and " " not in str(license_value) else None,
        license_raw=str(license_value) if license_value else None,
        version_licenses=licenses,
        summary=item.get("description") or nuspec.get("description") or None,
        homepage=item.get("projectUrl") or nuspec.get("project_url") or None,
        project_urls={"repository": repository_url} if repository_url else {},
        repository_url=repository_url,
        deprecated=deprecated,
        total_downloads=item.get("totalDownloads")
        if isinstance(item.get("totalDownloads"), int)
        else None,
        extra={"verified": item.get("verified")},
    )


def parse_nuspec(text: str) -> dict[str, Any]:
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    metadata = None
    for child in root:
        if _local_name(child.tag) == "metadata":
            metadata = child
            break
    if metadata is None:
        return {}
    license_value = None
    license_element = None
    repository = None
    repository_element = None
    for child in metadata:
        tag = _local_name(child.tag)
        if tag == "license":
            license_element = child
            license_value = (child.text or "").strip() or None
        elif tag == "licenseUrl" and license_value is None:
            license_value = (child.text or "").strip() or None
        elif tag == "repository":
            repository_element = child
            repository = child.get("url")
    if license_element is not None and license_element.get("type") == "expression":
        license_value = license_value or None
    return {
        "license": license_value,
        "repository": repository,
        "description": _xml_value(metadata, "description"),
        "project_url": _xml_value(metadata, "projectUrl"),
        "repository_commit": repository_element.get("commit") if repository_element is not None else None,
    }


# ---------------------------------------------------------------------------
# vulnerabilities
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class Vulnerability:
    id: str
    aliases: list[str] = field(default_factory=list)
    severity: str = "unknown"
    cvss_score: float | None = None
    summary: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    # One entry per source record (GHSA / PYSEC / RUSTSEC ...). A merged
    # advisory needs the highest of the per-record fixes: the lowest fix of one
    # record may still be affected by another.
    fixed_version_sets: list[list[str]] = field(default_factory=list)
    published: datetime | None = None
    url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "aliases": self.aliases,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "summary": self.summary,
            "fixed_versions": self.fixed_versions,
            "published": iso(self.published),
            "url": self.url,
        }


_SEVERITY_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "unknown",
}


def parse_osv_vulnerabilities(
    payload: Mapping[str, Any], ecosystem: str, package_name: str
) -> list[Vulnerability]:
    raw_vulns = payload.get("vulns") or []
    by_id: dict[str, Vulnerability] = {}
    groups: list[set[str]] = []

    for raw in raw_vulns:
        if not isinstance(raw, Mapping) or raw.get("withdrawn"):
            continue
        vuln_id = str(raw.get("id") or "").strip()
        if not vuln_id:
            continue
        aliases = [str(alias) for alias in (raw.get("aliases") or []) if alias]

        severity = "unknown"
        cvss_score: float | None = None
        database_specific = raw.get("database_specific") or {}
        label = _SEVERITY_MAP.get(str(database_specific.get("severity", "")).upper())
        if label:
            severity = label
        for entry in raw.get("severity") or []:
            vector = str(entry.get("score") or "")
            score = cvss3_base_score(vector)
            if score is None and re.match(r"^\d+(\.\d+)?$", vector):
                score = float(vector)
            if score is not None:
                cvss_score = score if cvss_score is None else max(cvss_score, score)
                derived = severity_from_cvss(score)
                if SEVERITY_ORDER[derived] > SEVERITY_ORDER[severity]:
                    severity = derived

        fixed: list[str] = []
        expected_ecosystem = OSV_ECOSYSTEM.get(ecosystem, ecosystem)
        for affected in raw.get("affected") or []:
            pkg = affected.get("package") or {}
            if str(pkg.get("ecosystem", "")).lower() != expected_ecosystem.lower():
                continue
            if canonical_package_name(ecosystem, str(pkg.get("name", ""))) != canonical_package_name(
                ecosystem, package_name
            ):
                continue
            for rng in affected.get("ranges") or []:
                for event in rng.get("events") or []:
                    if event.get("fixed"):
                        fixed.append(str(event["fixed"]))
        # Always link the OSV record itself: it is stable and machine-readable.

        vuln = Vulnerability(
            id=vuln_id,
            aliases=aliases,
            severity=severity,
            cvss_score=cvss_score,
            summary=(raw.get("summary") or raw.get("details", "")[:300] or None),
            fixed_versions=sorted(set(fixed)),
            published=parse_datetime(raw.get("published")),
            url=f"https://osv.dev/vulnerability/{vuln_id}",
        )
        by_id[vuln_id] = vuln
        identifier_set = {vuln_id, *aliases}
        # An advisory can bridge several alias groups (CVE <-> GHSA <-> PYSEC),
        # so merge every group it touches instead of only the first one.
        touched = [group for group in groups if group & identifier_set]
        merged_group = set(identifier_set)
        for group in touched:
            merged_group |= group
            groups.remove(group)
        groups.append(merged_group)

    # Collapse alias groups (GHSA + PYSEC + CVE records describe one issue).
    result: list[Vulnerability] = []
    used: set[str] = set()
    for group in groups:
        members = [by_id[identifier] for identifier in group if identifier in by_id]
        if not members:
            continue
        primary = _pick_primary_vulnerability(members)
        if primary.id in used:
            continue
        used.add(primary.id)
        severities = [member.severity for member in members]
        best = max(severities, key=lambda sev: SEVERITY_ORDER.get(sev, 0))
        primary.severity = best
        scores = [m.cvss_score for m in members if m.cvss_score is not None]
        if scores:
            primary.cvss_score = max(scores)
        fixed_sets = [
            sorted(set(member.fixed_versions)) for member in members if member.fixed_versions
        ]
        primary.fixed_versions = sorted({version for chunk in fixed_sets for version in chunk})
        primary.fixed_version_sets = fixed_sets
        aliases = {alias for member in members for alias in (*member.aliases, member.id)}
        aliases.discard(primary.id)
        primary.aliases = sorted(aliases)
        result.append(primary)

    result.sort(
        key=lambda v: (-SEVERITY_ORDER.get(v.severity, 0), v.id)
    )
    return result


def _pick_primary_vulnerability(members: Sequence[Vulnerability]) -> Vulnerability:
    def rank(vuln: Vulnerability) -> tuple[int, int]:
        if vuln.id.startswith("GHSA-"):
            return (0, 0)
        if vuln.id.startswith("CVE-"):
            return (1, 0)
        return (2, len(vuln.id))

    return sorted(members, key=rank)[0]


def pick_update_target(
    vulnerabilities: Sequence[Vulnerability],
    resolved_version: str,
    ecosystem: str,
    published_versions: Sequence[str] | None = None,
) -> str | None:
    """Lowest/most reliable version that clears every known advisory.

    OSV occasionally points at a fix that was never published on the registry,
    so the candidate is snapped to a real release when ``published_versions``
    is available.
    """
    if not vulnerabilities:
        return None

    def parse(version: str):
        if ecosystem in LOOSE_ECOSYSTEMS:
            return LooseVersion.parse(version)
        if ecosystem == "pypi":
            return Version(version) if _is_pep440(version) else None
        return parse_semver(version)

    def normalise(version: str) -> str:
        if ecosystem == "go":
            return version[1:] if version.startswith("v") else version
        return version

    current = parse(resolved_version)
    candidates: list[str] = []
    for vuln in vulnerabilities:
        version_sets = vuln.fixed_version_sets or (
            [vuln.fixed_versions] if vuln.fixed_versions else []
        )
        per_record: list[str] = []
        for version_set in version_sets:
            higher = []
            for fixed in version_set:
                parsed = parse(fixed)
                if parsed is None:
                    continue
                if current is None or parsed > current:
                    higher.append((parsed, fixed))
            if higher:
                per_record.append(min(higher, key=lambda item: item[0])[1])
        if per_record:
            # One issue can be described by several records: the highest of
            # their fixes is the one that clears all of them.
            candidates.append(
                max(per_record, key=lambda value: parse(value) or current)
            )
    if not candidates:
        return None
    parsed_candidates = [(parse(candidate), candidate) for candidate in candidates]
    parsed_candidates = [(item, candidate) for item, candidate in parsed_candidates if item is not None]
    if not parsed_candidates:
        return None
    target = max(parsed_candidates, key=lambda item: item[0])[1]

    if not published_versions:
        return target
    wanted = normalise(target)
    for published in published_versions:
        if normalise(published) == wanted:
            return published
    published = [(parse(version), version) for version in published_versions]
    published = [(parsed, version) for parsed, version in published if parsed is not None]
    target_parsed = parse(target)
    if target_parsed is None or not published:
        return None
    newer = [
        (parsed, version)
        for parsed, version in published
        if parsed >= target_parsed and (current is None or parsed > current)
    ]
    if newer:
        return min(newer, key=lambda item: item[0])[1]
    # No published release clears the advisory: recommending the current (or an
    # older) version would be wrong, so report that no fix is available.
    return None


def _is_pep440(version: str) -> bool:
    try:
        Version(version)
    except InvalidVersion:
        return False
    return True


# ---------------------------------------------------------------------------
# version resolution
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Resolution:
    version: str | None
    is_latest: bool
    error: str | None = None


def resolve_version(metadata: PackageMetadata, requested: str | None) -> Resolution:
    if not requested or requested.lower() == "latest":
        return Resolution(version=metadata.latest_version, is_latest=True)

    if metadata.ecosystem in {"npm", "cargo"}:
        tag = metadata.dist_tags.get(requested) if metadata.ecosystem == "npm" else None
        if tag:
            return Resolution(version=tag, is_latest=tag == metadata.latest_version)
        if requested in metadata.versions:
            return Resolution(
                version=requested, is_latest=requested == metadata.latest_version
            )
        match = pick_highest_npm(metadata.versions, requested)
        if match:
            return Resolution(version=match, is_latest=match == metadata.latest_version)
        return Resolution(
            version=None,
            is_latest=False,
            error=(
                f"no published {REGISTRY_LABEL[metadata.ecosystem]} version satisfies "
                f"{requested!r}"
            ),
        )

    if metadata.ecosystem == "go":
        wanted = requested.lstrip("v")
        for version in metadata.versions:
            if version.lstrip("v") == wanted:
                return Resolution(
                    version=version, is_latest=version == metadata.latest_version
                )
        if metadata.latest_version and metadata.latest_version.lstrip("v") == wanted:
            return Resolution(version=metadata.latest_version, is_latest=True)
        return Resolution(
            version=None,
            is_latest=False,
            error=(
                f"go module version {requested!r} is not published on the Go module proxy; "
                "Go requires an exact tagged version (for example v1.9.1)"
            ),
        )

    if metadata.ecosystem in LOOSE_ECOSYSTEMS:
        wanted = requested.lstrip("v")
        for version in metadata.versions:
            if version == requested or version.lstrip("v") == wanted:
                return Resolution(
                    version=version, is_latest=version == metadata.latest_version
                )
        match = pick_highest_loose(metadata.versions, requested)
        if match:
            return Resolution(version=match, is_latest=match == metadata.latest_version)
        return Resolution(
            version=None,
            is_latest=False,
            error=(
                f"no published {REGISTRY_LABEL[metadata.ecosystem]} version satisfies "
                f"{requested!r}"
            ),
        )

    # PyPI
    if requested in metadata.versions:
        return Resolution(version=requested, is_latest=requested == metadata.latest_version)
    try:
        parsed_requested = Version(requested)
    except InvalidVersion:
        parsed_requested = None

    if parsed_requested is not None:
        for version in metadata.versions:
            try:
                if Version(version) == parsed_requested:
                    return Resolution(
                        version=version, is_latest=version == metadata.latest_version
                    )
            except InvalidVersion:
                continue

    if re.search(r"[<>=!~*]", requested) or parsed_requested is None:
        try:
            specifier = SpecifierSet(requested if re.search(r"[<>=!~*]", requested) else f"=={requested}")
        except InvalidSpecifier:
            specifier = None
        if specifier is not None:
            candidates = []
            for version in metadata.versions:
                try:
                    parsed = Version(version)
                except InvalidVersion:
                    continue
                if parsed.is_prerelease and not specifier.prereleases:
                    continue
                if specifier.contains(parsed, prereleases=specifier.prereleases):
                    candidates.append((parsed, version))
            if candidates:
                best = max(candidates, key=lambda item: item[0])[1]
                return Resolution(
                    version=best, is_latest=best == metadata.latest_version
                )
    return Resolution(
        version=None,
        is_latest=False,
        error=f"version {requested!r} is not published on PyPI",
    )


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ScoringResult:
    score: int
    verdict: str
    reasons: list[dict[str, Any]]
    license: LicenseInfo
    slopsquatting_risk: str
    slopsquatting_signals: list[str]
    vulnerability_summary: dict[str, Any]
    update_target: str | None = None
    recommended_action: str = ""


def _levenshtein_within(left: str, right: str, limit: int = 2) -> int | None:
    if abs(len(left) - len(right)) > limit:
        return None
    if left == right:
        return 0
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i]
        best = i
        for j, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > limit:
            return None
        previous = current
    distance = previous[-1]
    return distance if distance <= limit else None


def find_typosquat_target(name: str, ecosystem: str) -> tuple[str, int] | None:
    lowered = name.lower()
    candidates = POPULAR_PACKAGES.get(ecosystem, ())
    lowered_candidates = {candidate.lower() for candidate in candidates}
    if lowered in lowered_candidates:
        return None
    for candidate in candidates:
        lowered_candidate = candidate.lower()
        if lowered.replace("-", "").replace("_", "") == lowered_candidate.replace("-", "").replace("_", ""):
            continue
        limit = 1 if len(lowered_candidate) < 8 else 2
        distance = _levenshtein_within(lowered, lowered_candidate, limit)
        if distance is not None and distance > 0:
            return candidate, distance
    return None


def score_package(
    *,
    metadata: PackageMetadata,
    resolved_version: str | None,
    is_latest: bool,
    vulnerabilities: Sequence[Vulnerability],
    weekly_downloads: int | None,
    downloads_source: str | None,
    github: Mapping[str, Any] | None,
    vulnerability_feed_ok: bool = True,
    now: datetime | None = None,
) -> ScoringResult:
    now = now or utcnow()
    score = 100
    reasons: list[dict[str, Any]] = []
    caps: list[int] = []
    signals: list[str] = []

    license_info = classify_license(
        metadata.license_expression,
        metadata.license_raw,
        metadata.license_classifiers,
    )

    # --- vulnerabilities ---------------------------------------------------
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for vuln in vulnerabilities:
        counts[vuln.severity if vuln.severity in counts else "unknown"] += 1
    weights = {"critical": 40, "high": 24, "medium": 9, "low": 3, "unknown": 2}
    vuln_penalty = min(
        55, sum(weights[sev] * counts[sev] for sev in weights)
    )
    if vuln_penalty:
        score -= vuln_penalty
        highest = max(
            (v.severity for v in vulnerabilities), key=lambda s: SEVERITY_ORDER.get(s, 0)
        )
        reasons.append(
            _reason(
                "known_vulnerabilities",
                f"{len(vulnerabilities)} known advisory(ies) affect this version "
                f"(highest severity: {highest})",
                -vuln_penalty,
                highest_severity=highest,
            )
        )
        if counts["critical"]:
            caps.append(20)
        elif counts["high"]:
            caps.append(70)
    if not vulnerability_feed_ok:
        score -= 12
        caps.append(74)
        reasons.append(
            _reason(
                "vulnerability_feed_unavailable",
                "the OSV vulnerability database could not be queried, so the package could not be cleared",
                -12,
            )
        )

    # --- license -----------------------------------------------------------
    license_penalty = {"permissive": 0, "copyleft_weak": 6, "copyleft_strong": 22, "unknown": 10}[
        license_info.category
    ]
    if license_penalty:
        score -= license_penalty
        if license_info.category == "copyleft_strong":
            caps.append(74)
            reasons.append(
                _reason(
                    "strong_copyleft_license",
                    f"license {license_info.spdx or license_info.raw} is strong copyleft; "
                    "shipping it in closed-source or SaaS code triggers source-disclosure obligations",
                    -license_penalty,
                )
            )
        elif license_info.category == "copyleft_weak":
            reasons.append(
                _reason(
                    "weak_copyleft_license",
                    f"license {license_info.spdx or license_info.raw} is weak copyleft; "
                    "review file-level obligations before redistribution",
                    -license_penalty,
                )
            )
        else:
            reasons.append(
                _reason(
                    "unknown_license",
                    "no recognizable license was declared; treat redistribution as risky",
                    -license_penalty,
                )
            )

    # --- lifecycle / maintenance ------------------------------------------
    version = resolved_version or metadata.latest_version
    if metadata.deprecated:
        score -= 15
        caps.append(70)
        reasons.append(
            _reason(
                "deprecated_package",
                f"the registry marks this package deprecated: {metadata.deprecated[:200]}",
                -15,
            )
        )
    if version and version in metadata.yanked_versions:
        score -= 30
        caps.append(25)
        reasons.append(
            _reason("yanked_release", f"version {version} has been yanked by its publisher", -30)
        )
    if github and github.get("archived"):
        score -= 12
        caps.append(72)
        reasons.append(
            _reason("archived_repository", "the source repository is archived", -12)
        )

    last_release = metadata.release_times.get(version) if version else metadata.latest_release_at
    days_since_release = days_between(now, last_release or metadata.latest_release_at)
    if days_since_release is not None:
        if days_since_release > 1_095:
            score -= 12
            caps.append(70)
            reasons.append(
                _reason(
                    "inactive_package",
                    f"no release in {days_since_release // 365} years",
                    -12,
                )
            )
        elif days_since_release > 730:
            score -= 8
            caps.append(74)
            reasons.append(
                _reason(
                    "stale_package", f"last release was {days_since_release} days ago", -8
                )
            )
        elif days_since_release > 365:
            score -= 4
            reasons.append(
                _reason(
                    "aging_package", f"last release was {days_since_release} days ago", -4
                )
            )

    # --- adoption ----------------------------------------------------------
    if weekly_downloads is not None:
        if weekly_downloads < 100:
            score -= 12
            reasons.append(
                _reason(
                    "very_low_downloads",
                    f"only {weekly_downloads:,} weekly downloads ({downloads_source})",
                    -12,
                )
            )
        elif weekly_downloads < 1_000:
            score -= 6
            reasons.append(
                _reason(
                    "low_downloads",
                    f"{weekly_downloads:,} weekly downloads ({downloads_source})",
                    -6,
                )
            )
        elif weekly_downloads < 10_000:
            score -= 2

    # --- slopsquatting -----------------------------------------------------
    # A package is a slopsquatting risk when it is freshly registered and has
    # no adoption yet (the shape of an LLM-invented name that an attacker later
    # uploads). An old but niche package is a warning, not a block.
    age_days = days_between(now, metadata.first_release_at)
    high_risk = False
    medium_risk = False
    if age_days is not None and age_days < 14:
        signals.append(f"first published {age_days} day(s) ago")
        high_risk = True
    elif age_days is not None and age_days < 90:
        signals.append(f"first published {age_days} days ago")
        medium_risk = True

    if weekly_downloads is not None:
        if weekly_downloads < 100:
            signals.append(f"only {weekly_downloads} weekly downloads")
            if age_days is None or age_days < 365:
                high_risk = True
            else:
                medium_risk = True
        elif weekly_downloads < 1_000:
            signals.append(f"{weekly_downloads} weekly downloads")
            medium_risk = True

    typosquat = find_typosquat_target(metadata.name, metadata.ecosystem)
    if typosquat:
        target, distance = typosquat
        signals.append(
            f"name is {distance} character(s) away from the popular package '{target}'"
        )
        medium_risk = True
        reasons.append(
            _reason(
                "typosquatting_suspicion",
                f"'{metadata.name}' closely resembles the popular package '{target}'; "
                "prompt-injected or hallucinated installs often land on such clones",
                -12,
            )
        )
        score -= 12
    if not metadata.repository_url and (weekly_downloads or 0) < 10_000:
        signals.append("no public source repository")

    if high_risk:
        risk = "high"
    elif medium_risk:
        risk = "medium"
    else:
        risk = "low"

    if risk == "high":
        score -= 30
        caps.append(30)
        reasons.append(
            _reason(
                "slopsquatting_risk_high",
                "new and/or nearly unused package: high slopsquatting / hallucinated-dependency risk",
                -30,
            )
        )
    elif risk == "medium":
        score -= 10
        caps.append(74)
        reasons.append(
            _reason(
                "slopsquatting_risk_medium",
                "weak provenance signals (recent package, low adoption or a look-alike name)",
                -10,
            )
        )

    if not is_latest and version and metadata.latest_version:
        reasons.append(
            _reason(
                "outdated_version",
                f"{version} is not the latest release ({metadata.latest_version})",
                0,
            )
        )

    for cap in caps:
        score = min(score, cap)
    score = clamp(score)

    if score >= 78:
        verdict = VERDICT_SAFE
    elif score >= 45:
        verdict = VERDICT_CAUTION
    else:
        verdict = VERDICT_BLOCK

    update_target = pick_update_target(
        vulnerabilities,
        version or "",
        metadata.ecosystem,
        published_versions=metadata.versions,
    )
    vulnerability_summary = {
        "total": len(vulnerabilities),
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "unknown": counts["unknown"],
        "highest_severity": max(
            (v.severity for v in vulnerabilities), key=lambda s: SEVERITY_ORDER.get(s, 0)
        )
        if vulnerabilities
        else None,
        "fix_available": bool(update_target),
        "recommended_fix_version": update_target,
    }

    reasons.sort(key=lambda item: item["impact"])
    return ScoringResult(
        score=score,
        verdict=verdict,
        reasons=reasons,
        license=license_info,
        slopsquatting_risk=risk,
        slopsquatting_signals=signals,
        vulnerability_summary=vulnerability_summary,
        update_target=update_target,
        recommended_action=_recommended_action(
            verdict=verdict,
            metadata=metadata,
            version=version,
            score=score,
            license_info=license_info,
            vulnerability_summary=vulnerability_summary,
            update_target=update_target,
            slopsquatting_risk=risk,
            days_since_release=days_since_release,
        ),
    )


def _recommended_action(
    *,
    verdict: str,
    metadata: PackageMetadata,
    version: str | None,
    score: int,
    license_info: LicenseInfo,
    vulnerability_summary: Mapping[str, Any],
    update_target: str | None,
    slopsquatting_risk: str,
    days_since_release: int | None,
) -> str:
    label = f"{metadata.name}@{version or metadata.latest_version}"
    if verdict == VERDICT_BLOCK:
        if slopsquatting_risk == "high":
            return (
                f"Do not install {label}: it looks like a slopsquatted or hallucinated package. "
                f"Verify the exact name on {metadata.registry_url} before adding it."
            )
        if vulnerability_summary.get("critical"):
            return (
                f"Do not install {label}: it has {vulnerability_summary['critical']} critical advisory(ies). "
                + (f"Upgrade to {update_target}." if update_target else "No fixed release is published yet.")
            )
        if update_target:
            return (
                f"Do not install {label}: {vulnerability_summary.get('total', 0)} advisory(ies) affect it. "
                f"Upgrade to {update_target}, which clears every one of them."
            )
        return (
            f"Do not install {label}: risk score {score}/100. "
            "Pick a maintained, permissively licensed alternative."
        )
    if verdict == VERDICT_CAUTION:
        if license_info.category == "copyleft_strong":
            return (
                f"Install {label} only after a license review: "
                f"{license_info.spdx or license_info.raw} requires source disclosure for "
                "distributed or hosted derivatives."
            )
        if update_target:
            return f"Prefer upgrading to {update_target} before shipping {label}."
        if vulnerability_summary.get("total"):
            return (
                f"{label} is usable but carries {vulnerability_summary['total']} known advisory(ies); "
                "review them or pin a patched release."
            )
        if days_since_release is not None and days_since_release > 365:
            return (
                f"{label} is usable but stale (no release in {days_since_release // 365} year(s)); "
                "monitor for a fork."
            )
        return f"{label} is acceptable with review (score {score}/100)."
    return f"Safe to install {label} (score {score}/100, no blocking signal)."


# ---------------------------------------------------------------------------
# auditor
# ---------------------------------------------------------------------------


class PackageAuditor:
    """Runs the multi-source lookup for one or many package requests."""

    def __init__(
        self,
        *,
        config: HttpConfig | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        github_token: str | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        now: Callable[[], datetime] = utcnow,
        downloads_enabled: bool = True,
    ) -> None:
        self.config = config or HttpConfig()
        self._http = HttpClient(
            self.config,
            transport=transport,
            sleep=sleep,
            github_token=github_token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"),
        )
        self._now = now
        self._downloads_enabled = downloads_enabled
        self._cache: dict[str, dict[str, Any]] = {}

    async def __aenter__(self) -> PackageAuditor:
        await self._http.__aenter__()
        return self

    async def __aexit__(self, *exc_info: Any) -> None:
        await self._http.__aexit__(*exc_info)

    # -- registry ---------------------------------------------------------
    async def fetch_registry(self, request: PackageRequest) -> tuple[PackageMetadata | None, HttpResult]:
        if request.ecosystem == "pypi":
            url = f"https://pypi.org/pypi/{quote(request.name)}/json"
            result = await self._http.request_json("GET", url)
            if result.ok and isinstance(result.data, Mapping):
                try:
                    return parse_pypi_payload(request.name, result.data), result
                except Exception as exc:  # malformed payload
                    result = HttpResult(
                        status="error",
                        http_status=result.http_status,
                        url=url,
                        error=f"unparseable PyPI metadata: {exc}",
                        elapsed_ms=result.elapsed_ms,
                    )
            return None, result

        if request.ecosystem == "npm":
            url = f"https://registry.npmjs.org/{quote(request.name, safe='@')}"
            result = await self._http.request_json("GET", url)
            if result.ok and isinstance(result.data, Mapping):
                try:
                    return parse_npm_payload(request.name, result.data), result
                except Exception as exc:
                    result = HttpResult(
                        status="error",
                        http_status=result.http_status,
                        url=url,
                        error=f"unparseable npm metadata: {exc}",
                        elapsed_ms=result.elapsed_ms,
                    )
            return None, result

        if request.ecosystem == "cargo":
            url = f"https://crates.io/api/v1/crates/{quote(request.name)}"
            result = await self._http.request_json("GET", url)
            if result.ok and isinstance(result.data, Mapping):
                try:
                    return parse_cargo_payload(request.name, result.data), result
                except Exception as exc:
                    result = HttpResult(
                        status="error",
                        http_status=result.http_status,
                        url=url,
                        error=f"unparseable crates.io metadata: {exc}",
                        elapsed_ms=result.elapsed_ms,
                    )
            return None, result

        if request.ecosystem == "go":
            return await self._fetch_go(request)
        if request.ecosystem == "maven":
            return await self._fetch_maven(request)
        if request.ecosystem == "rubygems":
            return await self._fetch_rubygems(request)
        if request.ecosystem == "packagist":
            return await self._fetch_packagist(request)
        if request.ecosystem == "nuget":
            return await self._fetch_nuget(request)

        return None, HttpResult(
            status="error",
            error=f"unsupported ecosystem {request.ecosystem!r}",
        )

    async def _fetch_go(self, request: PackageRequest) -> tuple[PackageMetadata | None, HttpResult]:
        escaped = escape_go_module_path(request.name)
        list_url = f"https://proxy.golang.org/{escaped}/@v/list"
        latest_url = f"https://proxy.golang.org/{escaped}/@latest"
        list_result, latest_result = await asyncio.gather(
            self._http.request_text("GET", list_url, attempts=2),
            self._http.request_json("GET", latest_url, attempts=2),
        )
        if not list_result.ok and not latest_result.ok:
            if list_result.http_status == 404 or latest_result.http_status == 404:
                primary = HttpResult(
                    status="not_found",
                    http_status=404,
                    url=list_url,
                    error="module not found",
                    elapsed_ms=list_result.elapsed_ms + latest_result.elapsed_ms,
                )
            else:
                primary = latest_result if list_result.status == "not_found" else list_result
            return None, primary

        versions = parse_go_version_list(
            list_result.data if isinstance(list_result.data, str) else ""
        )
        latest_version, latest_time = parse_go_info(latest_result.data)
        if latest_version and latest_version not in versions:
            versions.append(latest_version)
        release_times: dict[str, datetime] = {}
        if latest_version and latest_time:
            release_times[latest_version] = latest_time

        earliest = self._earliest_go_version(versions)
        if earliest:
            info_url = (
                f"https://proxy.golang.org/{escaped}/@v/"
                f"{escape_go_module_path(earliest)}.info"
            )
            info_result = await self._http.request_json("GET", info_url, attempts=1)
            version_at, time_at = parse_go_info(info_result.data)
            if time_at:
                release_times[version_at or earliest] = time_at

        metadata = parse_go_module(
            request.name,
            versions,
            latest_version or (versions[0] if versions else None),
            latest_time,
            release_times,
        )
        return metadata, (list_result if list_result.ok else latest_result)

    @staticmethod
    def _earliest_go_version(versions: Sequence[str]) -> str | None:
        parsed = [(parse_semver(version), version) for version in versions]
        parsed = [(item, version) for item, version in parsed if item is not None]
        if not parsed:
            return None
        return min(parsed, key=lambda entry: entry[0])[1]

    async def _fetch_maven(self, request: PackageRequest) -> tuple[PackageMetadata | None, HttpResult]:
        group, _, artifact = request.name.partition(":")
        group_path = group.replace(".", "/")
        metadata_url = (
            f"https://repo1.maven.org/maven2/{group_path}/{artifact}/maven-metadata.xml"
        )
        result = await self._http.request_text("GET", metadata_url)
        if not result.ok:
            return None, result
        try:
            parsed = parse_maven_metadata(result.data if isinstance(result.data, str) else "")
        except ET.ParseError as exc:
            return None, HttpResult(
                status="error",
                http_status=result.http_status,
                url=metadata_url,
                error=f"unparseable maven-metadata.xml: {exc}",
                elapsed_ms=result.elapsed_ms,
            )

        versions = parsed["versions"]
        latest = parsed["release"] or parsed["latest"] or (versions[-1] if versions else None)
        latest_release = parsed["last_updated"]

        solr_url = maven_search_url(group, artifact)
        solr = await self._http.request_json(
            "GET", solr_url, short_timeout=True, attempts=1
        )
        version_count = None
        if solr.ok and isinstance(solr.data, Mapping):
            docs = ((solr.data.get("response") or {}).get("docs") or [])
            if docs and isinstance(docs[0], Mapping):
                version_count = docs[0].get("versionCount")
                stamp = docs[0].get("timestamp")
                if isinstance(stamp, (int, float)) and stamp > 0:
                    latest_release = datetime.fromtimestamp(stamp / 1000, tz=UTC)
                if docs[0].get("latestVersion") and not latest:
                    latest = str(docs[0]["latestVersion"])

        metadata = PackageMetadata(
            ecosystem="maven",
            name=request.name,
            latest_version=latest,
            versions=versions,
            latest_release_at=latest_release,
            summary=None,
            extra={"version_count": version_count, "solr_status": solr.status},
        )
        return metadata, result

    async def _fetch_rubygems(self, request: PackageRequest) -> tuple[PackageMetadata | None, HttpResult]:
        name = request.name
        gem_url = f"https://rubygems.org/api/v1/gems/{quote(name)}.json"
        versions_url = f"https://rubygems.org/api/v1/versions/{quote(name)}.json"
        gem_result = await self._http.request_json("GET", gem_url)
        if not gem_result.ok:
            return None, gem_result
        versions_result = await self._http.request_json(
            "GET", versions_url, short_timeout=True, attempts=2
        )
        payload = gem_result.data if isinstance(gem_result.data, Mapping) else {}
        versions_payload = (
            versions_result.data
            if versions_result.ok and isinstance(versions_result.data, list)
            else []
        )
        return parse_rubygems_payload(name, payload, versions_payload), gem_result

    async def _fetch_packagist(self, request: PackageRequest) -> tuple[PackageMetadata | None, HttpResult]:
        name = request.name.lower()
        p2_url = f"https://repo.packagist.org/p2/{quote(name, safe='/')}.json"
        result = await self._http.request_json("GET", p2_url)
        if not result.ok:
            return None, result
        full_url = f"https://packagist.org/packages/{quote(name, safe='/')}.json"
        full = await self._http.request_json("GET", full_url, short_timeout=True, attempts=1)
        p2_payload = result.data if isinstance(result.data, Mapping) else {}
        full_payload = full.data if full.ok and isinstance(full.data, Mapping) else {}
        metadata = parse_packagist_payload(name, p2_payload, full_payload)
        if full_payload:
            metadata.extra["downloads_source"] = "packagist.org package metadata"
        return metadata, result

    async def _fetch_nuget(self, request: PackageRequest) -> tuple[PackageMetadata | None, HttpResult]:
        lower = request.name.lower()
        search_url = (
            "https://azuresearch-usnc.nuget.org/query?q=packageid:"
            f"{quote(lower)}&prerelease=true&semVerLevel=2.0.0&take=1"
        )
        search = await self._http.request_json("GET", search_url)
        if not search.ok:
            return None, search
        data = (search.data or {}).get("data") if isinstance(search.data, Mapping) else None
        if not data:
            return None, HttpResult(
                status="not_found",
                http_status=search.http_status,
                url=search_url,
                error="package not found",
                elapsed_ms=search.elapsed_ms,
            )

        registration_url = (
            f"https://api.nuget.org/v3/registration5-semver1/{quote(lower)}/index.json"
        )
        registration = await self._http.request_json(
            "GET", registration_url, short_timeout=True, attempts=1
        )
        entries, pending = nuget_registration_entries(
            registration.data if registration.ok and isinstance(registration.data, Mapping) else None
        )
        fetched_pages = 0
        for page_url in pending[:3]:
            page = await self._http.request_json("GET", page_url, attempts=1)
            if not page.ok:
                continue
            page_entries, _ = nuget_registration_entries({"items": [page.data]})
            entries.extend(page_entries)
            fetched_pages += 1

        nuspec = None
        flat_url = f"https://api.nuget.org/v3-flatcontainer/{quote(lower)}/index.json"
        flat = await self._http.request_json("GET", flat_url, short_timeout=True, attempts=1)
        flat_versions = (
            flat.data.get("versions")
            if flat.ok and isinstance(flat.data, Mapping) and isinstance(flat.data.get("versions"), list)
            else None
        )
        metadata = parse_nuget_payload(request.name, search.data, entries, nuspec, flat_versions)
        metadata.extra["registration_status"] = registration.status
        metadata.extra["registration_pages_fetched"] = fetched_pages
        metadata.extra["flatcontainer_status"] = flat.status
        return metadata, search

    # -- manifests --------------------------------------------------------
    async def fetch_manifest(
        self,
        url: str,
        manifest_format: str = "auto",
        include_dev: bool = True,
    ) -> ManifestResult:
        """Fetch a manifest from a public URL and parse it."""
        result = ManifestResult(source="manifest_url", requested_url=url)
        target = normalize_manifest_url(url)
        safe, reason = is_safe_manifest_url(target)
        if not safe:
            result.error = f"refused to fetch {url}: {reason}"
            return result
        response = await self._http.request_text("GET", target)
        if not response.ok:
            detail = f" ({response.error})" if response.error else ""
            result.error = f"could not fetch {target}: {response.status}{detail}"
            return result
        body = response.data if isinstance(response.data, str) else ""
        parsed = parse_manifest_text(
            body,
            manifest_format,
            include_dev,
            source="manifest_url",
            filename=target,
            url=target,
            requested_url=url,
        )
        if parsed.error and not body.strip():
            parsed.error = f"{target} returned an empty document"
        return parsed

    # -- supporting sources ----------------------------------------------
    async def _fetch_deps_dev_version(
        self, module: str, version: str | None
    ) -> tuple[Mapping[str, Any] | None, HttpResult | None]:
        if not version:
            return None, None
        url = (
            "https://api.deps.dev/v3/systems/go/packages/"
            f"{quote(module, safe='')}/versions/{quote(version, safe='')}"
        )
        result = await self._http.request_json(
            "GET", url, short_timeout=True, attempts=1
        )
        data = result.data if result.ok and isinstance(result.data, Mapping) else None
        return data, result
    async def fetch_downloads(self, metadata: PackageMetadata) -> tuple[int | None, str | None, HttpResult | None]:
        if not self._downloads_enabled:
            return None, None, None
        if metadata.ecosystem == "npm":
            url = f"https://api.npmjs.org/downloads/point/last-week/{quote(metadata.name, safe='@')}"
            result = await self._http.request_json("GET", url, short_timeout=True)
            if result.ok and isinstance(result.data, Mapping):
                downloads = result.data.get("downloads")
                if isinstance(downloads, int):
                    return downloads, "npm last-week", result
            return None, None, result
        if metadata.ecosystem == "cargo":
            # crates.io publishes a 90-day download count, not a weekly one.
            if metadata.recent_downloads is None:
                return None, None, None
            weekly = int(round(metadata.recent_downloads / 90 * 7))
            return weekly, "crates.io recent_downloads (90-day count, weekly estimate)", None
        if metadata.ecosystem == "packagist":
            if metadata.recent_downloads is None:
                return None, None, None
            return (
                metadata.recent_downloads,
                "packagist monthly downloads (weekly estimate)",
                None,
            )
        if metadata.ecosystem in {"rubygems", "nuget", "maven", "go"}:
            # These registries expose all-time counts only (or nothing at all).
            return None, None, None

        url = f"https://pypistats.org/api/packages/{quote(metadata.name)}/recent"
        # pypistats allows ~100 requests/hour per IP: one attempt, then degrade.
        result = await self._http.request_json("GET", url, short_timeout=True, attempts=1)
        if result.ok and isinstance(result.data, Mapping):
            data = result.data.get("data") or {}
            downloads = data.get("last_week")
            if isinstance(downloads, int):
                return downloads, "pypistats last-week", result
        return None, None, result

    async def _enrich_metadata(
        self, metadata: PackageMetadata, version: str | None
    ) -> list[dict[str, Any]]:
        """Second, version-specific registry call (POM, nuspec, crate version, .info)."""
        sources: list[dict[str, Any]] = []
        if not version:
            return sources

        if metadata.ecosystem == "cargo":
            if not metadata.version_licenses.get(version):
                url = (
                    f"https://crates.io/api/v1/crates/{quote(metadata.name)}/{quote(version)}"
                )
                result = await self._http.request_json("GET", url, attempts=1)
                sources.append(_source_entry("registry_version", result))
                if result.ok and isinstance(result.data, Mapping):
                    info = parse_cargo_version_payload(result.data)
                    if info["created_at"]:
                        metadata.release_times.setdefault(version, info["created_at"])
                    if info["license"]:
                        metadata.version_licenses[version] = str(info["license"])
                    if info["yanked"]:
                        metadata.yanked_versions.add(version)
            metadata.license_raw = metadata.version_licenses.get(version) or metadata.license_raw
            return sources

        if metadata.ecosystem == "go":
            if version not in metadata.release_times:
                url = (
                    f"https://proxy.golang.org/{escape_go_module_path(metadata.name)}/@v/"
                    f"{escape_go_module_path(version)}.info"
                )
                result = await self._http.request_json("GET", url, attempts=1)
                sources.append(_source_entry("version_info", result))
                version_at, time_at = parse_go_info(result.data)
                if time_at:
                    metadata.release_times[version_at or version] = time_at
                    if metadata.first_release_at is None:
                        metadata.first_release_at = time_at
            return sources

        if metadata.ecosystem == "maven":
            group, _, artifact = metadata.name.partition(":")
            pom_url = maven_pom_url(group, artifact, version)
            pom_result = await self._http.request_text("GET", pom_url, attempts=2)
            sources.append(_source_entry("pom", pom_result))
            if not pom_result.ok or not isinstance(pom_result.data, str):
                return sources
            try:
                pom = parse_pom_metadata(pom_result.data)
            except ET.ParseError:
                return sources
            inherited = pom
            hops = 0
            while hops < 3 and not inherited["licenses"] and inherited.get("parent"):
                parent = inherited["parent"] or {}
                parent_group = parent.get("group")
                parent_artifact = parent.get("artifact")
                parent_version = parent.get("version")
                if not parent_group or not parent_artifact or not parent_version:
                    break
                if "${" in parent_group + parent_artifact + parent_version:
                    break
                parent_result = await self._http.request_text(
                    "GET", maven_pom_url(parent_group, parent_artifact, parent_version), attempts=1
                )
                sources.append(_source_entry("pom_parent", parent_result))
                if not parent_result.ok or not isinstance(parent_result.data, str):
                    break
                try:
                    inherited = parse_pom_metadata(parent_result.data)
                except ET.ParseError:
                    break
                hops += 1

            licenses = pom["licenses"] or inherited["licenses"]
            if licenses:
                metadata.license_raw = " OR ".join(dict.fromkeys(licenses))
            scm = pom["scm_url"] or inherited["scm_url"]
            repository = scm_repository_url(scm)
            if repository:
                metadata.repository_url = repository
                metadata.project_urls["repository"] = repository
            if pom["description"]:
                metadata.summary = pom["description"]
            if pom["url"]:
                metadata.homepage = pom["url"]
            if pom["name"]:
                metadata.extra["pom_name"] = pom["name"]
            if pom.get("parent"):
                metadata.extra["pom_parent"] = pom["parent"]
            return sources

        if metadata.ecosystem == "nuget":
            if version not in metadata.release_times:
                # The registration *index* only inlines some pages; the
                # version document always has the publish date.
                version_url = (
                    "https://api.nuget.org/v3/registration5-semver1/"
                    f"{quote(metadata.name.lower())}/{quote(version.lower())}.json"
                )
                version_result = await self._http.request_json(
                    "GET", version_url, short_timeout=True, attempts=1
                )
                sources.append(_source_entry("registry_version", version_result))
                if version_result.ok and isinstance(version_result.data, Mapping):
                    payload = version_result.data
                    catalog = payload.get("catalogEntry")
                    if not isinstance(catalog, Mapping):
                        # A registration leaf points at the catalog document by URL.
                        catalog = {}
                    published = payload.get("published") or catalog.get("published")
                    moment = parse_datetime(published)
                    if moment and moment.year >= 2000:
                        metadata.release_times[version] = moment
                        if version == metadata.latest_version:
                            metadata.latest_release_at = moment
                    expression = catalog.get("licenseExpression")
                    if expression:
                        metadata.version_licenses.setdefault(version, str(expression))
                    deprecation = catalog.get("deprecation")
                    if isinstance(deprecation, Mapping):
                        alternate = deprecation.get("alternatePackage") or {}
                        target = alternate.get("id") if isinstance(alternate, Mapping) else None
                        metadata.deprecated = (
                            f"deprecated; use {target} instead"
                            if target
                            else "deprecated by its publisher"
                        )

            needs_license = not (metadata.version_licenses.get(version) or metadata.license_raw)
            if needs_license or not metadata.repository_url:
                lower = metadata.name.lower()
                nuspec_url = (
                    f"https://api.nuget.org/v3-flatcontainer/{quote(lower)}/"
                    f"{quote(version.lower())}/{quote(lower)}.nuspec"
                )
                result = await self._http.request_text("GET", nuspec_url, attempts=1)
                sources.append(_source_entry("nuspec", result))
                if result.ok and isinstance(result.data, str):
                    try:
                        info = parse_nuspec(result.data)
                    except ET.ParseError:
                        info = {}
                    license_value = info.get("license")
                    if license_value:
                        metadata.version_licenses[version] = str(license_value)
                        metadata.license_raw = metadata.license_raw or str(license_value)
                    if info.get("repository") and not metadata.repository_url:
                        metadata.repository_url = str(info["repository"])
                        metadata.project_urls["repository"] = str(info["repository"])
                    if info.get("description") and not metadata.summary:
                        metadata.summary = str(info["description"])
                    if info.get("project_url") and not metadata.homepage:
                        metadata.homepage = str(info["project_url"])
            return sources

        return sources

    async def fetch_vulnerabilities(
        self, metadata: PackageMetadata, version: str | None
    ) -> tuple[list[Vulnerability], HttpResult]:
        body = {
            "package": {
                "name": osv_package_name(metadata.ecosystem, metadata.name),
                "ecosystem": OSV_ECOSYSTEM.get(metadata.ecosystem, metadata.ecosystem),
            }
        }
        if version:
            body["version"] = version.lstrip("v") if metadata.ecosystem == "go" else version
        result = await self._http.request_json(
            "POST", "https://api.osv.dev/v1/query", json_body=body
        )
        if result.ok and isinstance(result.data, Mapping):
            return (
                parse_osv_vulnerabilities(result.data, metadata.ecosystem, metadata.name),
                result,
            )
        return [], result

    async def fetch_github(self, repository_url: str | None) -> tuple[dict[str, Any] | None, HttpResult | None]:
        parsed = parse_github_repo(repository_url)
        if not parsed:
            return None, None
        owner, repo = parsed
        url = f"https://api.github.com/repos/{owner}/{repo}"
        result = await self._http.request_json("GET", url, github=True, attempts=2)
        if result.http_status == 401 and self._http.has_github_token:
            # The configured token is rejected (expired, scoped, or a proxy
            # token). Fall back to the anonymous quota instead of losing the
            # repository signals entirely.
            fallback = await self._http.request_json(
                "GET", url, github=True, anonymous=True, attempts=2
            )
            if fallback.status != "unauthorized":
                result = fallback
        if result.ok and isinstance(result.data, Mapping):
            data = result.data
            return (
                {
                    "owner": owner,
                    "repo": repo,
                    "stars": data.get("stargazers_count"),
                    "forks": data.get("forks_count"),
                    "open_issues": data.get("open_issues_count"),
                    "archived": bool(data.get("archived")),
                    "disabled": bool(data.get("disabled")),
                    "pushed_at": data.get("pushed_at"),
                    "created_at": data.get("created_at"),
                    "default_branch": data.get("default_branch"),
                    "license": ((data.get("license") or {}).get("spdx_id")),
                    "html_url": data.get("html_url"),
                    "github_status": "ok",
                },
                result,
            )
        if result.http_status == 401:
            # Anonymous calls from shared/datacenter IPs are rejected outright.
            result.status = "unauthorized"
        elif result.status == "error" and result.http_status in {403, 429}:
            result.status = "rate_limited"
        return {"owner": owner, "repo": repo, "github_status": result.status}, result

    # -- audit ------------------------------------------------------------
    async def audit(self, request: PackageRequest) -> dict[str, Any]:
        cached = self._cache.get(request.key)
        if cached is not None:
            return dict(cached)

        now = self._now()
        metadata, registry = await self.fetch_registry(request)
        sources: list[dict[str, Any]] = [_source_entry("registry", registry)]

        if metadata is None:
            item = self._failure_item(request, registry, sources, now)
            self._cache[request.key] = item
            return dict(item)

        resolution = resolve_version(metadata, request.version)
        if resolution.version is None:
            item = self._version_missing_item(request, metadata, resolution, registry, sources, now)
            self._cache[request.key] = item
            return dict(item)

        version = resolution.version
        sources.extend(await self._enrich_metadata(metadata, version))

        downloads, downloads_source, downloads_result = await self.fetch_downloads(metadata)
        if downloads_result is not None:
            sources.append(_source_entry("downloads", downloads_result))

        vulnerabilities, osv_result = await self.fetch_vulnerabilities(metadata, version)
        sources.append(_source_entry("osv", osv_result))

        github, github_result = await self.fetch_github(metadata.repository_url)
        if github_result is not None:
            sources.append(_source_entry("github", github_result))
        if metadata.ecosystem == "go" and not metadata.license_raw:
            # The Go module proxy carries no license: use the repository's SPDX
            # id, or deps.dev (free, no auth) when GitHub is unavailable.
            if github and github.get("license"):
                metadata.license_raw = str(github["license"])
            else:
                fallback, deps_result = await self._fetch_deps_dev_version(
                    metadata.name, version
                )
                if deps_result is not None:
                    sources.append(_source_entry("deps_dev", deps_result))
                licenses = (fallback or {}).get("licenses") or []
                if licenses:
                    metadata.license_raw = " OR ".join(str(item) for item in licenses)

        scoring = score_package(
            metadata=metadata,
            resolved_version=version,
            is_latest=resolution.is_latest,
            vulnerabilities=vulnerabilities,
            weekly_downloads=downloads,
            downloads_source=downloads_source,
            github=github,
            vulnerability_feed_ok=osv_result.ok,
            now=now,
        )

        release_at = metadata.release_times.get(version) or metadata.latest_release_at
        package_age_days = days_between(now, metadata.first_release_at)
        item = {
            "canonical_key": f"{metadata.ecosystem}:{request.canonical_name}",
            "ecosystem": metadata.ecosystem,
            "name": metadata.name,
            "registry_url": metadata.registry_url,
            "version_requested": request.version,
            "version_resolved": version,
            "version_latest": metadata.latest_version,
            "is_latest": resolution.is_latest,
            "verdict": scoring.verdict,
            "score": scoring.score,
            "verdict_summary": _summary_sentence(scoring, metadata, version),
            "recommended_action": scoring.recommended_action,
            **scoring.license.to_dict(),
            "vulnerabilities": [vuln.to_dict() for vuln in vulnerabilities],
            "vulnerability_summary": scoring.vulnerability_summary,
            "slopsquatting_risk": scoring.slopsquatting_risk,
            "slopsquatting_signals": scoring.slopsquatting_signals,
            "maintenance": {
                "first_release_at": iso(metadata.first_release_at),
                "latest_release_at": iso(metadata.latest_release_at),
                "version_release_at": iso(release_at),
                "package_age_days": package_age_days,
                "days_since_release": days_between(now, release_at),
                "deprecated": bool(metadata.deprecated),
                "deprecation_message": metadata.deprecated,
                "yanked": version in metadata.yanked_versions,
                "archived": bool(github and github.get("archived")),
                "release_count": len(metadata.versions),
            },
            "adoption": {
                "weekly_downloads": downloads,
                "downloads_source": downloads_source,
                "total_downloads": metadata.total_downloads,
                "github_stars": (github or {}).get("stars"),
                "github_forks": (github or {}).get("forks"),
            },
            "repository_url": metadata.repository_url,
            "homepage": metadata.homepage,
            "summary": metadata.summary,
            "found_in": request.origin,
            "dependency_scope": request.scope,
            "github": github,
            "reasons": scoring.reasons,
            "sources": sources,
            "lookup_completed": True,
            "charged": True,
            "audited_at": iso(now),
        }
        self._cache[request.key] = item
        return dict(item)

    def _failure_item(
        self,
        request: PackageRequest,
        registry: HttpResult,
        sources: list[dict[str, Any]],
        now: datetime,
    ) -> dict[str, Any]:
        if registry.status == "not_found":
            message = (
                f"{request.name!r} does not exist on {REGISTRY_LABEL[request.ecosystem]}. "
                "Hallucinated package names are a classic slopsquatting entry point."
            )
            return {
                "canonical_key": f"{request.ecosystem}:{request.canonical_name}",
                "ecosystem": request.ecosystem,
                "name": request.name,
                "registry_url": registry_page_url(request.ecosystem, request.name),
                "version_requested": request.version,
                "version_resolved": None,
                "version_latest": None,
                "is_latest": False,
                "verdict": VERDICT_BLOCK,
                "score": 0,
                "verdict_summary": (
                    f"BLOCK 0/100 — {request.ecosystem}:{request.name} is not published; "
                    "do not install it."
                ),
                "recommended_action": (
                    f"Do not install {request.ecosystem}:{request.name}: it is not published. "
                    "Check the spelling and confirm the intended package before installing."
                ),
                "license": None,
                "license_spdx": None,
                "license_category": "unknown",
                "license_risk": "unknown",
                "license_source": None,
                "license_note": None,
                "vulnerabilities": [],
                "vulnerability_summary": {
                    "total": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "unknown": 0,
                    "highest_severity": None,
                    "fix_available": False,
                    "recommended_fix_version": None,
                },
                "slopsquatting_risk": "high",
                "slopsquatting_signals": ["package not found in the public registry"],
                "maintenance": None,
                "adoption": {"weekly_downloads": None, "downloads_source": None, "total_downloads": None},
                "repository_url": None,
                "homepage": None,
                "summary": None,
                "github": None,
                "found_in": request.origin,
                "dependency_scope": request.scope,
                "reasons": [
                    _reason("package_not_found", message, -100),
                ],
                "sources": sources,
                "lookup_completed": True,
                "charged": True,
                "audited_at": iso(now),
            }

        reason_code = "registry_unreachable"
        if registry.status == "rate_limited":
            reason_code = "registry_rate_limited"
        elif registry.status == "timeout":
            reason_code = "registry_timeout"
        message = (
            f"could not read {REGISTRY_LABEL[request.ecosystem]} metadata "
            f"({registry.error or registry.status}); no verdict was reached and nothing was billed"
        )
        return {
            "canonical_key": f"{request.ecosystem}:{request.canonical_name}",
            "ecosystem": request.ecosystem,
            "name": request.name,
            "registry_url": None,
            "version_requested": request.version,
            "version_resolved": None,
            "version_latest": None,
            "is_latest": False,
            "verdict": VERDICT_UNKNOWN,
            "score": None,
            "verdict_summary": (
                f"UNKNOWN — {request.ecosystem}:{request.name} could not be audited "
                f"({registry.status})."
            ),
            "recommended_action": (
                "Audit did not complete. Retry the lookup before installing, or check the registry manually."
            ),
            "license": None,
            "license_spdx": None,
            "license_category": "unknown",
            "license_risk": "unknown",
            "license_source": None,
            "license_note": None,
            "vulnerabilities": [],
            "vulnerability_summary": None,
            "slopsquatting_risk": "unknown",
            "slopsquatting_signals": [],
            "maintenance": None,
            "adoption": {"weekly_downloads": None, "downloads_source": None, "total_downloads": None},
            "repository_url": None,
            "homepage": None,
            "summary": None,
            "github": None,
            "found_in": request.origin,
            "dependency_scope": request.scope,
            "reasons": [_reason(reason_code, message, 0)],
            "sources": sources,
            "lookup_completed": False,
            "charged": False,
            "audited_at": iso(now),
        }

    def _version_missing_item(
        self,
        request: PackageRequest,
        metadata: PackageMetadata,
        resolution: Resolution,
        registry: HttpResult,
        sources: list[dict[str, Any]],
        now: datetime,
    ) -> dict[str, Any]:
        signals = [
            "requested version is not published (typical of a hallucinated pin)"
        ]
        typosquat = find_typosquat_target(metadata.name, metadata.ecosystem)
        if typosquat:
            target, distance = typosquat
            signals.append(
                f"name is {distance} character(s) away from the popular package '{target}'"
            )
        return {
            "canonical_key": f"{metadata.ecosystem}:{request.canonical_name}",
            "ecosystem": metadata.ecosystem,
            "name": metadata.name,
            "registry_url": metadata.registry_url,
            "version_requested": request.version,
            "version_resolved": None,
            "version_latest": metadata.latest_version,
            "is_latest": False,
            "verdict": VERDICT_BLOCK,
            "score": 5,
            "verdict_summary": (
                f"BLOCK 5/100 — {metadata.name} exists but version {request.version!r} does not; "
                f"latest published version is {metadata.latest_version}."
            ),
            "recommended_action": (
                f"Do not install the unknown version {request.version!r}. "
                f"Pin an existing release such as {metadata.latest_version}."
            ),
            "license": None,
            "license_spdx": None,
            "license_category": "unknown",
            "license_risk": "unknown",
            "license_source": None,
            "license_note": None,
            "vulnerabilities": [],
            "vulnerability_summary": None,
            "slopsquatting_risk": "high" if typosquat else "medium",
            "slopsquatting_signals": signals,
            "maintenance": {
                "first_release_at": iso(metadata.first_release_at),
                "latest_release_at": iso(metadata.latest_release_at),
                "version_release_at": None,
                "package_age_days": days_between(now, metadata.first_release_at),
                "days_since_release": None,
                "deprecated": bool(metadata.deprecated),
                "deprecation_message": metadata.deprecated,
                "yanked": False,
                "archived": None,
                "release_count": len(metadata.versions),
            },
            "adoption": {"weekly_downloads": None, "downloads_source": None, "total_downloads": None},
            "repository_url": metadata.repository_url,
            "homepage": metadata.homepage,
            "summary": metadata.summary,
            "github": None,
            "found_in": request.origin,
            "dependency_scope": request.scope,
            "reasons": [_reason("version_not_found", resolution.error or "version not found", -95)],
            "sources": sources,
            "lookup_completed": True,
            "charged": True,
            "audited_at": iso(now),
        }

    async def audit_stream(
        self, requests: Sequence[PackageRequest], concurrency: int = 5
    ) -> AsyncIterator[dict[str, Any]]:
        """Yield each verdict as soon as it is ready.

        The Actor bills and stores per package while the batch is still running,
        so an aborted run never leaves finished (and paid) work unbilled.
        """
        semaphore = asyncio.Semaphore(max(1, concurrency))
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()

        async def run_one(request: PackageRequest) -> None:
            async with semaphore:
                try:
                    item = await self.audit(request)
                except Exception as exc:  # keep one bad package from killing the batch
                    item = self._failure_item(
                        request,
                        HttpResult(status="error", error=f"{type(exc).__name__}: {exc}"),
                        [],
                        self._now(),
                    )
                    item["verdict_summary"] = (
                        f"UNKNOWN — {request.ecosystem}:{request.name} failed while auditing "
                        f"({type(exc).__name__})."
                    )
                await queue.put(item)

        tasks = [asyncio.create_task(run_one(request)) for request in requests]
        try:
            for _ in range(len(tasks)):
                yield await queue.get()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def audit_many(
        self, requests: Sequence[PackageRequest], concurrency: int = 5
    ) -> list[dict[str, Any]]:
        return [item async for item in self.audit_stream(requests, concurrency=concurrency)]


def invalid_entry_item(entry: InvalidEntry, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    return {
        "canonical_key": None,
        "ecosystem": None,
        "name": None,
        "registry_url": None,
        "version_requested": None,
        "version_resolved": None,
        "version_latest": None,
        "is_latest": False,
        "verdict": VERDICT_UNKNOWN,
        "score": None,
        "verdict_summary": f"UNKNOWN — invalid input: {entry.error}",
        "recommended_action": (
            "Fix the package entry (ecosystem must be pypi or npm, "
            "name must be a valid package name)."
        ),
        "license": None,
        "license_spdx": None,
        "license_category": "unknown",
        "license_risk": "unknown",
        "license_source": None,
        "license_note": None,
        "vulnerabilities": [],
        "vulnerability_summary": None,
        "slopsquatting_risk": "unknown",
        "slopsquatting_signals": [],
        "maintenance": None,
        "adoption": {"weekly_downloads": None, "downloads_source": None, "total_downloads": None},
        "repository_url": None,
        "homepage": None,
        "summary": None,
        "github": None,
        "found_in": None,
        "dependency_scope": None,
        "reasons": [_reason("invalid_input", entry.error, 0)],
        "raw_input": entry.raw if isinstance(entry.raw, (str, int, float, bool, type(None))) else str(entry.raw),
        "sources": [],
        "lookup_completed": False,
        "charged": False,
        "audited_at": iso(now),
    }


def _summary_sentence(
    scoring: ScoringResult, metadata: PackageMetadata, version: str | None
) -> str:
    top = "; ".join(reason["message"] for reason in scoring.reasons[:3] if reason["impact"] < 0)
    label = f"{metadata.ecosystem}:{metadata.name}@{version}"
    headline = f"{scoring.verdict} {scoring.score}/100 — {label}"
    headline += f" ({scoring.license.spdx or scoring.license.category} license)"
    if scoring.vulnerability_summary.get("total"):
        headline += (
            f", {scoring.vulnerability_summary['total']} advisory(ies),"
            f" highest {scoring.vulnerability_summary.get('highest_severity')}"
        )
    if top:
        headline += f". {top[0].upper()}{top[1:]}"
    return headline
