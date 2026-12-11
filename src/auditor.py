"""Package security, license and slopsquatting audit engine.

Everything here talks to free, official JSON APIs only:

* PyPI metadata          https://pypi.org/pypi/{name}/json
* PyPI download stats    https://pypistats.org/api/packages/{name}/recent
* npm registry metadata  https://registry.npmjs.org/{name}
* npm download stats     https://api.npmjs.org/downloads/point/last-week/{name}
* OSV.dev vulnerabilities https://api.osv.dev/v1/query
* GitHub repository      https://api.github.com/repos/{owner}/{repo}  (optional token)

The module is deliberately free of any Apify SDK import so it can be unit
tested, scripted and reused outside the Actor runtime.
"""

from __future__ import annotations

import asyncio
import math
import os
import random
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlparse

import httpx
from packaging.licenses import (
    InvalidLicenseExpression,
    canonicalize_license_expression,
)
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

MAX_PACKAGES = 50
USER_AGENT = "apify-package-auditor/0.1 (MCP package security audit actor)"

ECOSYSTEMS = ("pypi", "npm")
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
}
REGISTRY_LABEL = {"pypi": "PyPI", "npm": "npm"}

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

    @property
    def canonical_name(self) -> str:
        if self.ecosystem == "pypi":
            return normalize_pypi_name(self.name)
        return self.name.lower()

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.canonical_name}@{self.version or 'latest'}"


_NAME_RE = {
    "pypi": re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$"),
    "npm": re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$"),
}
_VERSION_RE = re.compile(r"^[<>=~^!*\s]{0,4}[A-Za-z0-9][A-Za-z0-9.*+!_<>=\s^~|,-]{0,79}$")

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
        # npm uses @ for versions, but scoped names also start with @
        at = value.rfind("@")
        if at > 0:
            value, version = value[:at].strip(), value[at + 1:].strip() or None

    if not value:
        raise InvalidPackage(f"no package name in {raw!r}")
    if len(value) > 214:
        raise InvalidPackage("package name is longer than 214 characters")
    if not _NAME_RE[ecosystem].match(value):
        raise InvalidPackage(f"{value!r} is not a valid {REGISTRY_LABEL[ecosystem]} package name")
    if version is not None and not _VERSION_RE.match(version):
        raise InvalidPackage(f"{version!r} is not a usable version selector")
    return PackageRequest(ecosystem=ecosystem, name=value, version=version, raw=raw)


def coerce_request(entry: Any, default_ecosystem: str = "pypi") -> PackageRequest:
    if isinstance(entry, str):
        return parse_package_string(entry, default_ecosystem)
    if isinstance(entry, Mapping):
        ecosystem_raw = str(entry.get("ecosystem") or entry.get("registry") or default_ecosystem)
        ecosystem = ECOSYSTEM_ALIASES.get(ecosystem_raw.strip().lower())
        if ecosystem is None:
            raise InvalidPackage(f"unsupported ecosystem {ecosystem_raw!r} (use pypi or npm)")
        name = str(entry.get("name") or entry.get("package") or "").strip()
        version_value = entry.get("version")
        version = str(version_value).strip() if version_value not in (None, "") else None
        if not name:
            raise InvalidPackage("package object without a name")
        if not _NAME_RE[ecosystem].match(name):
            raise InvalidPackage(f"{name!r} is not a valid {REGISTRY_LABEL[ecosystem]} package name")
        if version is not None and not _VERSION_RE.match(version):
            raise InvalidPackage(f"{version!r} is not a usable version selector")
        return PackageRequest(ecosystem=ecosystem, name=name, version=version, raw=str(entry))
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

    @property
    def registry_url(self) -> str:
        if self.ecosystem == "pypi":
            return f"https://pypi.org/project/{self.name}/"
        return f"https://www.npmjs.com/package/{self.name}"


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
        for affected in raw.get("affected") or []:
            pkg = affected.get("package") or {}
            if str(pkg.get("ecosystem", "")).lower() != ecosystem.lower():
                continue
            if normalize_pypi_name(str(pkg.get("name", ""))) != normalize_pypi_name(package_name):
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
        fixed = sorted({version for member in members for version in member.fixed_versions})
        primary.fixed_versions = fixed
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
        return Version(version) if ecosystem == "pypi" and _is_pep440(version) else parse_semver(version)

    current = parse(resolved_version)
    candidates: list[str] = []
    for vuln in vulnerabilities:
        higher = []
        for fixed in vuln.fixed_versions:
            parsed = parse(fixed)
            if parsed is None:
                continue
            if current is None or parsed > current:
                higher.append((parsed, fixed))
        if higher:
            candidates.append(min(higher, key=lambda item: item[0])[1])
    if not candidates:
        return None
    parsed_candidates = [(parse(candidate), candidate) for candidate in candidates]
    parsed_candidates = [(p, c) for p, c in parsed_candidates if p is not None]
    if not parsed_candidates:
        return None
    target = max(parsed_candidates, key=lambda item: item[0])[1]

    if not published_versions:
        return target
    if target in published_versions:
        return target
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
    if metadata.ecosystem == "npm":
        tag = metadata.dist_tags.get(requested)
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
            error=f"no published npm version satisfies {requested!r}",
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
    if lowered in candidates:
        return None
    for candidate in candidates:
        if lowered.replace("-", "").replace("_", "") == candidate.replace("-", "").replace("_", ""):
            continue
        limit = 1 if len(candidate) < 8 else 2
        distance = _levenshtein_within(lowered, candidate, limit)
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

    # -- supporting sources ----------------------------------------------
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
        url = f"https://pypistats.org/api/packages/{quote(metadata.name)}/recent"
        # pypistats allows ~100 requests/hour per IP: one attempt, then degrade.
        result = await self._http.request_json("GET", url, short_timeout=True, attempts=1)
        if result.ok and isinstance(result.data, Mapping):
            data = result.data.get("data") or {}
            downloads = data.get("last_week")
            if isinstance(downloads, int):
                return downloads, "pypistats last-week", result
        return None, None, result

    async def fetch_vulnerabilities(
        self, metadata: PackageMetadata, version: str | None
    ) -> tuple[list[Vulnerability], HttpResult]:
        body = {
            "package": {
                "name": metadata.name if metadata.ecosystem == "npm" else normalize_pypi_name(metadata.name),
                "ecosystem": "PyPI" if metadata.ecosystem == "pypi" else "npm",
            }
        }
        if version:
            body["version"] = version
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
        downloads, downloads_source, downloads_result = await self.fetch_downloads(metadata)
        if downloads_result is not None:
            sources.append(_source_entry("downloads", downloads_result))

        vulnerabilities, osv_result = await self.fetch_vulnerabilities(metadata, version)
        sources.append(_source_entry("osv", osv_result))

        github, github_result = await self.fetch_github(metadata.repository_url)
        if github_result is not None:
            sources.append(_source_entry("github", github_result))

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
                "github_stars": (github or {}).get("stars"),
                "github_forks": (github or {}).get("forks"),
            },
            "repository_url": metadata.repository_url,
            "homepage": metadata.homepage,
            "summary": metadata.summary,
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
                "registry_url": f"https://pypi.org/project/{request.name}/"
                if request.ecosystem == "pypi"
                else f"https://www.npmjs.com/package/{request.name}",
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
                "adoption": {"weekly_downloads": None, "downloads_source": None},
                "repository_url": None,
                "homepage": None,
                "summary": None,
                "github": None,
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
            "adoption": {"weekly_downloads": None, "downloads_source": None},
            "repository_url": None,
            "homepage": None,
            "summary": None,
            "github": None,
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
            "adoption": {"weekly_downloads": None, "downloads_source": None},
            "repository_url": metadata.repository_url,
            "homepage": metadata.homepage,
            "summary": metadata.summary,
            "github": None,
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
        "adoption": {"weekly_downloads": None, "downloads_source": None},
        "repository_url": None,
        "homepage": None,
        "summary": None,
        "github": None,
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
