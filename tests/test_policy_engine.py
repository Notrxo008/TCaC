"""Tests for the policy engine, original samples, and traceability schema."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policies.policy_engine import PolicyEngine  # noqa: E402


@pytest.fixture(scope="module")
def requirements():
    with open(ROOT / "config" / "requirements.yaml", "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@pytest.fixture(scope="module")
def compliant_plan():
    with open(ROOT / "examples" / "compliant_plan.json", "r", encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def non_compliant_plan():
    with open(ROOT / "examples" / "non_compliant_plan.json", "r", encoding="utf-8") as fh:
        return json.load(fh)


def _findings_by_policy(evidence, policy_id):
    return [r for r in evidence["results"] if r["policy_id"] == policy_id]


# --------------------------------------------------------------- core sanity
def test_non_compliant_plan_fails(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    assert evidence["overall_result"] == "FAILED"
    assert evidence["summary"]["failed"] >= 5


def test_pol_001_detects_missing_encryption(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    failed = [r for r in _findings_by_policy(evidence, "POL-001") if r["result"] == "FAILED"]
    assert failed, "Expected POL-001 to fail on unencrypted S3 bucket"
    assert failed[0]["requirement_id"] == "REQ-001"


def test_pol_002_detects_public_acl(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    failed = [r for r in _findings_by_policy(evidence, "POL-002") if r["result"] == "FAILED"]
    assert failed, "Expected POL-002 to fail on public-read bucket"


def test_pol_003_detects_missing_tags(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    failed = [r for r in _findings_by_policy(evidence, "POL-003") if r["result"] == "FAILED"]
    assert failed, "Expected POL-003 to fail somewhere"


def test_pol_004_detects_wildcard_admin(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    failed = [r for r in _findings_by_policy(evidence, "POL-004") if r["result"] == "FAILED"]
    assert failed, "Expected POL-004 to fail on wildcard admin IAM policy"
    assert "violations" in failed[0]["evidence"]


def test_pol_005_detects_missing_cloudtrail(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    failed = [r for r in _findings_by_policy(evidence, "POL-005") if r["result"] == "FAILED"]
    assert failed, "Expected POL-005 to fail when no CloudTrail is defined"


def test_traceability_fields_present(requirements, non_compliant_plan):
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(non_compliant_plan)
    required_fields = {
        "requirement_id", "policy_id", "source_framework",
        "legal_or_policy_clause", "technical_control", "resource",
        "result", "severity", "reason", "remediation", "evidence",
    }
    for r in evidence["results"]:
        missing = required_fields - set(r.keys())
        assert not missing, f"Finding missing traceability fields: {missing}"


def test_planned_values_format_supported(requirements):
    """The engine should also accept native `terraform show -json` shape."""
    plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.x",
                        "type": "aws_s3_bucket",
                        "name": "x",
                        "values": {"bucket": "x", "tags": {}},
                    }
                ]
            }
        }
    }
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(plan)
    assert evidence["overall_result"] == "FAILED"


def test_engine_has_15_active_policies(requirements):
    """Sanity check: every active requirement maps to a registered policy."""
    engine = PolicyEngine(requirements)
    assert len(engine.requirements_by_policy) == 15
    for pid in engine.requirements_by_policy.keys():
        assert pid in PolicyEngine.POLICY_REGISTRY, f"{pid} not registered"
