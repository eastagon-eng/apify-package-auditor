"""End-to-end Actor runs in the Apify local runtime with test pay-per-event.

Verifies the whole chain: input schema shape -> audits -> default dataset ->
charging-log dataset -> SUMMARY key-value store. Needs network, so it is opt-in:

    RUN_NETWORK_TESTS=1 .venv/bin/python -m pytest tests/test_actor_run.py -v
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_NETWORK_TESTS") != "1",
    reason="network tests are opt-in (set RUN_NETWORK_TESTS=1)",
)

ROOT = Path(__file__).resolve().parents[1]


def run_actor(tmp_path: Path, actor_input: dict, *, extra_env: dict | None = None):
    storage = tmp_path / "storage"
    kvs = storage / "key_value_stores" / "default"
    kvs.mkdir(parents=True)
    (kvs / "INPUT.json").write_text(json.dumps(actor_input), encoding="utf-8")

    env = {
        **os.environ,
        "ACTOR_TEST_PAY_PER_EVENT": "true",
        "APIFY_LOCAL_STORAGE_DIR": str(storage),
        "PYTHONPATH": str(ROOT),
        "PYTHONUNBUFFERED": "1",
    }
    env.update(extra_env or {})

    process = subprocess.run(
        [sys.executable, "-m", "src"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    items = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((storage / "datasets" / "default").glob("*.json"))
        if not path.name.startswith("__")
    ]
    charges = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((storage / "datasets" / "charging-log").glob("*.json"))
        if not path.name.startswith("__")
    ]
    summary = None
    summary_path = kvs / "SUMMARY"
    if summary_path.exists():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    return process, items, charges, summary


def test_local_run_writes_dataset_and_charges_once_per_package(tmp_path: Path) -> None:
    actor_input = {
        "packages": [
            "pypi:requests",
            "pypi:definitely-not-a-real-pkg-99999",
            "npm:express@4.19.2",
        ],
        "concurrency": 3,
    }
    process, items, charges, summary = run_actor(tmp_path, actor_input)

    assert process.returncode == 0, process.stderr[-3000:]
    assert len(items) == 3
    verdicts = {item["name"]: item["verdict"] for item in items}
    assert verdicts["requests"] in {"SAFE", "CAUTION"}
    assert verdicts["definitely-not-a-real-pkg-99999"] == "BLOCK"
    assert verdicts["express"] in {"SAFE", "CAUTION", "BLOCK"}

    package_charges = [charge for charge in charges if charge["event_name"] == "package-audited"]
    assert len(package_charges) == 3, charges
    assert all(charge["charged_count"] == 1 for charge in package_charges)
    keys = {charge["idempotency_key"] for charge in package_charges}
    assert any(key.startswith("pypi:requests@") for key in keys)

    assert summary is not None
    assert summary["billing"]["charged_events"] == 3
    assert summary["billing"]["event"] == "package-audited"
    assert summary["blocked"] >= 1
    assert summary["gate"]["should_fail"] is False


def test_local_run_fails_the_gate_but_still_writes_results(tmp_path: Path) -> None:
    actor_input = {
        "packages": ["pypi:definitely-not-a-real-pkg-99999"],
        "fail_on_verdict": "block",
    }
    process, items, charges, summary = run_actor(tmp_path, actor_input)

    assert process.returncode == 1
    assert len(items) == 1
    assert items[0]["verdict"] == "BLOCK"
    assert summary["gate"]["should_fail"] is True
    assert any(charge["event_name"] == "package-audited" for charge in charges)


def test_local_run_does_not_charge_for_invalid_input(tmp_path: Path) -> None:
    actor_input = {"packages": ["pypi:", "npm:bad/name"]}
    process, items, charges, summary = run_actor(tmp_path, actor_input)

    assert process.returncode == 0, process.stderr[-3000:]
    assert len(items) == 2
    assert all(item["verdict"] == "UNKNOWN" for item in items)
    assert all(item["charged"] is False for item in items)
    assert not [charge for charge in charges if charge["event_name"] == "package-audited"]
    assert summary["billing"]["charged_events"] == 0
    assert len(summary["invalid_entries"]) == 2


def test_local_run_reads_a_manifest_and_merges_packages(tmp_path: Path) -> None:
    actor_input = {
        "packages": ["npm:lodash@4.17.21"],
        "manifest_text": (
            '{"dependencies": {"express": "^5.0.0"},'
            ' "devDependencies": {"left-pad": "^1.3.0"}}'
        ),
        "include_dev_dependencies": False,
        "concurrency": 3,
    }
    process, items, charges, summary = run_actor(tmp_path, actor_input)

    assert process.returncode == 0, process.stderr[-3000:]
    assert {item["name"] for item in items} == {"lodash", "express"}
    assert len([item for item in items if item["charged"]]) == 2
    manifests = summary["manifests"]
    assert len(manifests) == 1
    assert manifests[0]["format"] == "package.json"
    assert manifests[0]["packages_read"] == 1
    assert summary["ecosystems"] == {"npm": 2}
    express = next(item for item in items if item["name"] == "express")
    assert express["found_in"] == "manifest_text"
    assert express["dependency_scope"] == "runtime"


def test_local_run_covers_extra_ecosystems(tmp_path: Path) -> None:
    actor_input = {
        "packages": [
            "cargo:serde",
            "go:github.com/gin-gonic/gin@v1.9.1",
            "maven:org.apache.logging.log4j:log4j-core@2.14.1",
            "rubygems:nokogiri@1.16.0",
            "packagist:monolog/monolog",
            "nuget:Newtonsoft.Json@13.0.3",
        ],
        "concurrency": 3,
    }
    process, items, charges, summary = run_actor(tmp_path, actor_input)

    assert process.returncode == 0, process.stderr[-3000:]
    assert len(items) == 6
    ecosystems = {item["ecosystem"] for item in items}
    assert ecosystems == {"cargo", "go", "maven", "rubygems", "packagist", "nuget"}
    by_eco = {item["ecosystem"]: item for item in items}
    assert by_eco["maven"]["verdict"] == "BLOCK"
    assert by_eco["cargo"]["license_category"] == "permissive"
    assert by_eco["go"]["version_resolved"] == "v1.9.1"
    assert by_eco["nuget"]["license_spdx"] == "MIT"
    assert by_eco["packagist"]["verdict"] in {"SAFE", "CAUTION"}
    assert by_eco["rubygems"]["vulnerability_summary"]["total"] >= 1
    assert all(item["verdict"] != "UNKNOWN" for item in items)
    assert summary["ecosystems"] == {
        "cargo": 1,
        "go": 1,
        "maven": 1,
        "rubygems": 1,
        "packagist": 1,
        "nuget": 1,
    }
