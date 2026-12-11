"""Live end-to-end verification against the real public APIs.

    .venv/bin/python scripts/verify_live.py [--json out.json] [--markdown out.md]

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
    PackageAuditor,
    parse_package_string,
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
]


async def run(packages: list[str], concurrency: int) -> list[dict]:
    requests = [parse_package_string(entry) for entry in packages]
    async with PackageAuditor(
        config=HttpConfig(attempts=3, backoff_base=0.3),
        github_token=os.environ.get("GITHUB_TOKEN"),
    ) as auditor:
        return await auditor.audit_many(requests, concurrency=concurrency)


def table(items: list[dict]) -> str:
    header = (
        "| verdict | score | package | version | license | CVEs | slopsquat | week downloads |\n"
        "| --- | --- | --- | --- | --- | --- | --- | --- |\n"
    )
    rows = []
    for item in items:
        summary = item.get("vulnerability_summary") or {}
        downloads = (item.get("adoption") or {}).get("weekly_downloads")
        rows.append(
            "| {verdict} | {score} | {eco}:{name} | {version} | {license} | {cves} | {slop} | {dl} |".format(
                verdict=item.get("verdict"),
                score=item.get("score"),
                eco=item.get("ecosystem"),
                name=item.get("name"),
                version=item.get("version_resolved") or "-",
                license=item.get("license_spdx") or item.get("license_category"),
                cves=summary.get("total", "-"),
                slop=item.get("slopsquatting_risk"),
                dl=f"{downloads:,}" if isinstance(downloads, int) else "-",
            )
        )
    return header + "\n".join(rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("packages", nargs="*", default=None)
    parser.add_argument("--json", dest="json_path")
    parser.add_argument("--markdown", dest="markdown_path")
    parser.add_argument("--concurrency", type=int, default=4)
    args = parser.parse_args()

    packages = args.packages or DEFAULT_PACKAGES
    started = datetime.now(UTC)
    items = asyncio.run(run(packages, args.concurrency))

    rendered = table(items)
    print(rendered)
    print()
    for item in items:
        print(f"- {item['verdict_summary']}")

    payload = {
        "generated_at": started.isoformat(),
        "packages": packages,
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
