"""Tests for verdict semantics (NOT_APPLICABLE, INDETERMINATE), mapping cardinality,
canonical digests and Ed25519 signing."""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from policies.policy_engine import (PolicyEngine, canonical_sha256, load_plan, sign_report,
                                    verify_report, verify_signature)

ROOT = Path(__file__).resolve().parents[1]
REQS = yaml.safe_load((ROOT / "config" / "requirements.yaml").read_text(encoding="utf-8"))
EDGE = ROOT / "examples" / "edge_cases"
EXT = ROOT / "examples" / "external_plans"


def _results(ev, pid, res=None):
    return [r for r in ev["results"] if r["policy_id"] == pid and (res is None or r["resource"] == res)]


def test_no_applicable_resource_is_not_applicable_not_pass():
    plan = {"resources": [{"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "name": "a", "values": {}}]}
    ev = PolicyEngine(REQS).evaluate(plan)
    na = _results(ev, "POL-012")
    assert na and all(r["result"] == "NOT_APPLICABLE" and r["resource"] == "n/a" for r in na)
    assert ev["summary"]["not_applicable"] >= 1


def test_unresolvable_local_link_is_indeterminate():
    ev = PolicyEngine(REQS).evaluate(load_plan(str(EDGE / "h24.json")))
    r = _results(ev, "POL-002", "aws_s3_bucket.b")[0]
    assert r["result"] == "INDETERMINATE"
    assert r["evidence"]["unresolved_candidates"]


def test_resolvable_variable_link_still_passes():
    ev = PolicyEngine(REQS).evaluate(load_plan(str(EDGE / "h23.json")))
    assert _results(ev, "POL-002", "aws_s3_bucket.b")[0]["result"] == "PASSED"


def test_unknown_policy_document_is_indeterminate():
    ev = PolicyEngine(REQS).evaluate(load_plan(str(EXT / "plan_with_iam_data_block__tfplan.json")))
    assert _results(ev, "POL-015", "aws_s3_bucket.example")[0]["result"] == "INDETERMINATE"


def test_cli_exit_codes(tmp_path):
    reqs = str(ROOT / "config" / "requirements.yaml")
    def run(plan, *extra):
        return subprocess.run([sys.executable, str(ROOT / "main.py"), "scan", "-i", str(plan), "-r", reqs,
                               "-o", str(tmp_path / "e.json"), *extra], cwd=ROOT, capture_output=True).returncode
    assert run(ROOT / "examples" / "scenarios" / "00_baseline_compliant.json") == 0
    assert run(ROOT / "examples" / "scenarios" / "01_baseline_all_broken.json") == 1
    # h24 has only an INDETERMINATE (POL-002) besides n/a findings? Build a minimal plan to be sure.
    plan = json.loads((EDGE / "h24.json").read_text())
    p = tmp_path / "h24.json"
    p.write_text(json.dumps(plan))
    ev = PolicyEngine(REQS).evaluate(plan)
    expected = {"FAILED": 1, "INDETERMINATE": 2, "PASSED": 0}[ev["overall_result"]]
    assert run(p) == expected
    if ev["overall_result"] == "INDETERMINATE":
        assert run(p, "--on-indeterminate", "fail") == 1
        assert run(p, "--on-indeterminate", "pass") == 0


def test_one_to_many_and_many_to_one_mapping():
    reqs = copy.deepcopy(REQS)
    r = reqs["requirements"]
    r["REQ-001"]["mapped_policy_id"] = ["POL-001", "POL-015"]          # 1 requirement -> 2 rules
    r["REQ-X"] = dict(r["REQ-013"], legal_or_policy_clause="Second requirement sharing POL-013")  # 2 -> 1
    plan = load_plan(str(ROOT / "examples" / "scenarios" / "01_baseline_all_broken.json"))
    ev = PolicyEngine(reqs).evaluate(plan)
    assert {x["requirement_id"] for x in _results(ev, "POL-015")} == {"REQ-001", "REQ-015"}
    assert {x["requirement_id"] for x in _results(ev, "POL-013")} == {"REQ-013", "REQ-X"}


def test_digest_excludes_itself_and_is_canonical():
    plan = load_plan(str(ROOT / "examples" / "scenarios" / "01_baseline_all_broken.json"))
    ev = PolicyEngine(REQS).evaluate(plan)
    assert verify_report(ev)
    reordered = json.loads(json.dumps(ev, indent=4, sort_keys=False))
    assert verify_report(dict(reversed(list(reordered.items()))))   # key order is irrelevant
    assert canonical_sha256(plan) == canonical_sha256(json.loads(json.dumps(plan, indent=3)))


def test_rewritten_report_with_recomputed_digest_is_caught_only_by_signature():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    plan = load_plan(str(ROOT / "examples" / "scenarios" / "01_baseline_all_broken.json"))
    ev = sign_report(PolicyEngine(REQS).evaluate(plan), priv, key_id="test")
    assert verify_signature(ev, pub)
    forged = copy.deepcopy(ev)
    forged["results"][0]["result"] = "PASSED"
    assert not verify_report(forged)                      # naive edit: digest mismatch
    body = {k: v for k, v in forged.items() if k != "signature"}
    body["provenance"] = {k: v for k, v in body["provenance"].items() if k != "report_sha256"}
    forged["provenance"]["report_sha256"] = canonical_sha256(body)
    assert verify_report(forged)                          # attacker recomputed the digest ...
    assert not verify_signature(forged, pub)              # ... but cannot re-sign without the key


def test_gate_on_constructed_unresolved_only_plan(tmp_path):
    plan = ROOT / "examples" / "constructed" / "compliant_except_local_pab_link.json"
    ev = PolicyEngine(REQS).evaluate(load_plan(str(plan)))
    assert ev["overall_result"] == "INDETERMINATE" and ev["summary"]["failed"] == 0
    reqs = str(ROOT / "config" / "requirements.yaml")
    def run(*extra):
        return subprocess.run([sys.executable, str(ROOT / "main.py"), "scan", "-i", str(plan), "-r", reqs,
                               "-o", str(tmp_path / "e.json"), *extra], cwd=ROOT, capture_output=True).returncode
    assert run() == 2 and run("--on-indeterminate", "fail") == 1 and run("--on-indeterminate", "pass") == 0


def test_catalogue_diff_and_source_reuse():
    sys.path.insert(0, str(ROOT / "scripts"))
    import catalogue_diff as CD
    new = copy.deepcopy(REQS)
    new["catalogue_version"] = "2.1.0"
    new["requirements"]["REQ-013"]["sources"][0]["mapping"] = "partial"
    d = CD.diff(REQS, new)
    assert d["changed"]["REQ-013"]["fields"] == ["sources"] and d["rules_to_review"] == ["POL-013"]
    assert any(x["requirement"] == "REQ-001" for x in CD.citing(REQS, "SC-28"))
