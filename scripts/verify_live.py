"""Live end-to-end verification against the real public APIs.

    .venv/bin/python scripts/verify_live.py [--json out.json] [--markdown out.md]
                                            [--manifest-text file] [--manifest-url url]

Prints a verdict table and writes the full dataset items so the numbers quoted
in the README and the release notes can be reproduced.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import pathlib
import sys
from datetime import UTC, datetime

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.auditor import (  # noqa: E402
    HttpConfig,
    ManifestResult,
    PackageAuditor,
    merge_package_sources,
    parse_manifest_text,
)

DEFAULT_PACKAGES = [
    "pypi:requests",
    "pypi:urllib3==1.26.4",
    "pypi:definitely-not-a-real-pkg-99999",
    "pypi:PyMuPDF",
    "pypi:flask",
    "npm:express",
    "npm:lodash@4.17.20",
    "npm:@types/node@^20.0.0",
    "npm:reqeust@1.0.0",
    "cargo:serde",
    "cargo:time==0.1.0",
    "cargo:not-a-real-crate-xyz",
    "go:github.com/gin-gonic/gin@v1.9.1",
    "go:golang.org/x/text@v0.3.5",
    "maven:org.apache.logging.log4j:log4j-core@2.14.1",
    "maven:org.springframework:spring-core",
    "rubygems:nokogiri@1.16.0",
    "rubygems:rails",
    "packagist:monolog/monolog",
    "packagist:symfony/http-kernel@6.4.0",
    "nuget:Newtonsoft.Json@13.0.3",
    "nuget:Serilog",
]

DEFAULT_MANIFEST_TEXT = json.dumps(
    {
        "dependencies": {"express": "^5.0.0"},
        "devDependencies": {"left-pad": "^1.3.0"},
    }
)


async def run(
    packages: list[str],
    concurrency: int,
    manifests: list[ManifestResult],
) -> list[dict]:
    requests, _, _, _ = merge_package_sources(packages, "pypi", manifests)
    async with PackageAuditor(
        config=HttpConfig(attempts=3, backoff_base=0.3),
        github_token=os.environ.get("GITHUB_TOKEN"),
    ) as auditor:
        return await auditor.audit_many(requests, concurrency=concurrency)


async def load_manifests(args: argparse.Namespace) -> list[ManifestResult]:
    manifests: list[ManifestResult] = []
    if args.manifest_text:
        path = pathlib.Path(args.manifest_text)
        text = path.read_text(encoding="utf-8") if path.exists() else args.manifest_text
        manifests.append(parse_manifest_text(text, args.manifest_format, True))
    elif args.manifest_url:
        async with PackageAuditor(
            config=HttpConfig(attempts=3, backoff_base=0.3),
            github_token=os.environ.get("GITHUB_TOKEN"),
        ) as auditor:
            manifests.append(await auditor.fetch_manifest(args.manifest_url, args.manifest_format, True))
    return manifests


def table(items: list[dict]) -> str:
    header = (
        "| verdict | score | package | version | license | advisories | fix | slopsquat | downloads |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n"
    )
    rows = []
    for item in items:
        summary = item.get("vulnerability_summary") or {}
        adoption = item.get("adoption") or {}
        downloads = adoption.get("weekly_downloads")
        if not isinstance(downloads, int):
            downloads = adoption.get("total_downloads")
            label = f"total {downloads:,}" if isinstance(downloads, int) else "-"
        else:
            label = f"{downloads:,}"
        rows.append(
            "| {verdict} | {score} | {eco}:{name} | {version} | {license} | {cves} | {fix} | {slop} | {dl} |".format(
                verdict=item.get("verdict"),
                score=item.get("score"),
                eco=item.get("ecosystem"),
                name=item.get("name"),
                version=item.get("version_resolved") or "-",
                license=item.get("license_spdx") or item.get("license_category"),
                cves=summary.get("total", "-"),
                fix=summary.get("recommended_fix_version") or "-",
                slop=item.get("slopsquatting_risk"),
                dl=label,
            )
        )
    return header + "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("packages", nargs="*", default=None)
    parser.add_argument("--json", dest="json_path")
    parser.add_argument("--markdown", dest="markdown_path")
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--manifest-text", dest="manifest_text")
    parser.add_argument("--manifest-url", dest="manifest_url")
    parser.add_argument("--manifest-format", dest="manifest_format", default="auto")
    parser.add_argument(
        "--with-sample-manifest",
        action="store_true",
        help="also audit the sample package.json manifest",
    )
    args = parser.parse_args()

    packages = args.packages or DEFAULT_PACKAGES
    manifests = asyncio.run(load_manifests(args))
    if args.with_sample_manifest:
        manifests.append(parse_manifest_text(DEFAULT_MANIFEST_TEXT, "auto", True))

    started = datetime.now(UTC)
    items = asyncio.run(run(packages, args.concurrency, manifests))

    rendered = table(items)
    print(rendered)
    print()
    for item in items:
        print(f"- {item['verdict_summary']}")

    payload = {
        "generated_at": started.isoformat(),
        "packages": packages,
        "manifests": [manifest.to_summary() for manifest in manifests],
        "items": items,
    }
    if args.json_path:
        path = pathlib.Path(args.json_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nwrote {path}")
    if args.markdown_path:
        path = pathlib.Path(args.markdown_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered + "\n", encoding="utf-8")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
