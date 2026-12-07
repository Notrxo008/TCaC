"""Auto-generated scenario tests.

For every scenario in examples/scenarios/manifest.json, this module emits
two parametrized test cases:

    - test_scenario_overall_result   — overall PASS/FAIL matches expectation
    - test_scenario_failed_policies  — exact set of failing policies matches

This means adding a new scenario file + manifest entry automatically grows
the test suite — no test code needs to change.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Set

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policies.policy_engine import PolicyEngine  # noqa: E402

SCENARIOS_DIR = ROOT / "examples" / "scenarios"
MANIFEST = SCENARIOS_DIR / "manifest.json"


def _load_manifest():
    with open(MANIFEST, "r", encoding="utf-8") as fh:
        return json.load(fh)["scenarios"]


SCENARIOS = _load_manifest()
SCENARIO_IDS = [s["file"] for s in SCENARIOS]


@pytest.fixture(scope="module")
def engine():
    with open(ROOT / "config" / "requirements.yaml", "r", encoding="utf-8") as fh:
        return PolicyEngine(yaml.safe_load(fh))


def _scan(engine: PolicyEngine, scenario_file: str):
    with open(SCENARIOS_DIR / scenario_file, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    return engine.evaluate(plan)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=SCENARIO_IDS)
def test_scenario_overall_result(engine, scenario):
    evidence = _scan(engine, scenario["file"])
    expected_failed = bool(scenario["expected_failed_policies"])
    if expected_failed:
        assert evidence["overall_result"] == "FAILED", (
            f"{scenario['file']}: expected FAILED, got {evidence['overall_result']}"
        )
    else:
        assert evidence["overall_result"] == "PASSED", (
            f"{scenario['file']}: expected PASSED, got {evidence['overall_result']}"
        )


@pytest.mark.parametrize("scenario", SCENARIOS, ids=SCENARIO_IDS)
def test_scenario_failed_policies(engine, scenario):
    evidence = _scan(engine, scenario["file"])
    actual: Set[str] = {
        r["policy_id"] for r in evidence["results"] if r["result"] == "FAILED"
    }
    expected: Set[str] = set(scenario["expected_failed_policies"])
    assert actual == expected, (
        f"\n  Scenario: {scenario['file']}\n"
        f"  Expected failures: {sorted(expected) or '[]'}\n"
        f"  Actual failures:   {sorted(actual) or '[]'}\n"
        f"  Missing:           {sorted(expected - actual) or '[]'}\n"
        f"  Unexpected:        {sorted(actual - expected) or '[]'}"
    )


@pytest.mark.parametrize("scenario", SCENARIOS, ids=SCENARIO_IDS)
def test_scenario_findings_carry_traceability(engine, scenario):
    """Every finding must populate the full traceability schema."""
    required = {
        "requirement_id", "policy_id", "source_framework",
        "legal_or_policy_clause", "technical_control", "resource",
        "result", "severity", "reason", "remediation", "evidence",
    }
    evidence = _scan(engine, scenario["file"])
    for r in evidence["results"]:
        missing = required - set(r.keys())
        assert not missing, (
            f"{scenario['file']} finding missing fields: {missing}"
        )
