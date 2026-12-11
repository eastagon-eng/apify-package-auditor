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
    actor_input = {"packages": ["pypi:", "maven:com.example:thing"]}
    process, items, charges, summary = run_actor(tmp_path, actor_input)

    assert process.returncode == 0, process.stderr[-3000:]
    assert len(items) == 2
    assert all(item["verdict"] == "UNKNOWN" for item in items)
    assert all(item["charged"] is False for item in items)
    assert not [charge for charge in charges if charge["event_name"] == "package-audited"]
    assert summary["billing"]["charged_events"] == 0
    assert len(summary["invalid_entries"]) == 2
