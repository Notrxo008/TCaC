"""Per-rule unit tests (one violating and one conforming case for each of the
15 rules), plus loader, provenance and scope-statement tests for TCaC.

These tests make the requirement -> rule -> test link explicit for every
requirement (checked by experiment E4)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policies.policy_engine import PolicyEngine, load_plan, verify_report  # noqa: E402

TAGS = {"Owner": "o", "Environment": "e", "DataClassification": "c"}


@pytest.fixture(scope="module")
def engine():
    with open(ROOT / "config" / "requirements.yaml", encoding="utf-8") as fh:
        return PolicyEngine(yaml.safe_load(fh))


def verdict(engine, resources, policy, resource=None):
    ev = engine.evaluate({"resources": resources})
    hits = [r for r in ev["results"] if r["policy_id"] == policy and (resource is None or r["resource"] == resource)]
    assert hits, f"no finding for {policy}"
    return "FAILED" if any(r["result"] == "FAILED" for r in hits) else "PASSED"


def res(t, n, **v):
    return {"address": f"{t}.{n}", "type": t, "name": n, "values": v}


def pol(action, resource="*", effect="Allow"):
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": effect, "Action": action, "Resource": resource}]})


BUCKET = res("aws_s3_bucket", "b", bucket="bkt", tags=TAGS)
TRAIL_OK = res("aws_cloudtrail", "t", is_multi_region_trail=True, enable_log_file_validation=True, tags=TAGS)

CASES = [
    # policy, conforming resources, violating resources
    ("POL-001", [BUCKET, res("aws_s3_bucket_server_side_encryption_configuration", "s", bucket="bkt",
                             rule=[{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}])],
                [BUCKET]),
    ("POL-002", [BUCKET, res("aws_s3_bucket_public_access_block", "p", bucket="bkt", block_public_acls=True,
                             block_public_policy=True, ignore_public_acls=True, restrict_public_buckets=True)],
                [res("aws_s3_bucket", "b", bucket="bkt", acl="public-read")]),
    ("POL-003", [res("aws_ebs_volume", "v", encrypted=True, tags=TAGS)],
                [res("aws_ebs_volume", "v", encrypted=True, tags={"Owner": "o"})]),
    ("POL-004", [res("aws_iam_policy", "p", policy=pol("s3:GetObject", "arn:aws:s3:::b/*"))],
                [res("aws_iam_role_policy", "p", role="r", policy=pol("*"))]),
    ("POL-005", [TRAIL_OK], [res("aws_cloudtrail", "t", is_multi_region_trail=False)]),
    ("POL-006", [BUCKET, res("aws_s3_bucket_versioning", "v", bucket="bkt",
                             versioning_configuration=[{"status": "Enabled"}])],
                [BUCKET]),
    ("POL-007", [BUCKET, res("aws_s3_bucket_logging", "l", bucket="bkt", target_bucket="logs")], [BUCKET]),
    ("POL-008", [res("aws_security_group", "s", ingress=[{"from_port": 22, "to_port": 22, "protocol": "tcp",
                                                          "cidr_blocks": ["10.0.0.0/8"]}])],
                [res("aws_security_group_rule", "r", type="ingress", from_port=3389, to_port=3389,
                     protocol="tcp", cidr_blocks=["0.0.0.0/0"])]),
    ("POL-009", [res("aws_security_group", "s", ingress=[{"from_port": 443, "to_port": 443, "protocol": "tcp",
                                                          "cidr_blocks": ["0.0.0.0/0"]}])],
                [res("aws_security_group", "s", ingress=[{"from_port": 0, "to_port": 0, "protocol": "-1",
                                                          "cidr_blocks": ["0.0.0.0/0"]}])]),
    ("POL-010", [res("aws_iam_role", "r", tags=TAGS)], [res("aws_iam_access_key", "k", user="alice")]),
    ("POL-011", [res("aws_iam_policy", "p", policy=pol("iam:PassRole", "arn:aws:iam::1:role/app"))],
                [res("aws_iam_policy", "p", policy=pol("iam:*"))]),
    ("POL-012", [res("aws_ebs_volume", "v", encrypted=True)], [res("aws_ebs_volume", "v")]),
    ("POL-013", [res("aws_db_instance", "d", storage_encrypted=True)], [res("aws_db_instance", "d")]),
    ("POL-014", [TRAIL_OK], [res("aws_cloudtrail", "t", is_multi_region_trail=True)]),
    ("POL-015", [BUCKET, res("aws_s3_bucket_policy", "p", bucket="bkt", policy=json.dumps({"Statement": [
        {"Effect": "Deny", "Action": "s3:*", "Principal": "*", "Resource": "*",
         "Condition": {"Bool": {"aws:SecureTransport": False}}}]}))], [BUCKET]),
]


@pytest.mark.parametrize("policy,ok,bad", CASES, ids=[c[0] for c in CASES])
def test_rule_conforming(engine, policy, ok, bad):
    assert verdict(engine, ok, policy) == "PASSED"


@pytest.mark.parametrize("policy,ok,bad", CASES, ids=[c[0] for c in CASES])
def test_rule_violating(engine, policy, ok, bad):
    assert verdict(engine, bad, policy) == "FAILED"


def test_every_requirement_has_a_rule_case():
    with open(ROOT / "config" / "requirements.yaml", encoding="utf-8") as fh:
        reqs = yaml.safe_load(fh)["requirements"]
    assert {r["mapped_policy_id"] for r in reqs.values()} == {c[0] for c in CASES}


def test_reference_resolution_links_unknown_bucket(engine):
    plan = {
        "planned_values": {"root_module": {"resources": [
            {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "values": {}},
            {"address": "aws_s3_bucket_versioning.v", "mode": "managed", "type": "aws_s3_bucket_versioning",
             "name": "v", "values": {"versioning_configuration": [{"status": "Enabled"}]}}]}},
        "configuration": {"root_module": {"resources": [
            {"address": "aws_s3_bucket.b", "mode": "managed", "type": "aws_s3_bucket", "name": "b", "expressions": {}},
            {"address": "aws_s3_bucket_versioning.v", "mode": "managed", "type": "aws_s3_bucket_versioning",
             "name": "v", "expressions": {"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}}}]}},
    }
    ev = engine.evaluate(plan)
    assert [r["result"] for r in ev["results"] if r["policy_id"] == "POL-006"] == ["PASSED"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_loader_encodings(tmp_path, encoding):
    f = tmp_path / "p.json"
    f.write_bytes(json.dumps({"resources": []}).encode(encoding))
    assert load_plan(str(f)) == {"resources": []}


def test_provenance_binds_input_and_detects_tampering(engine):
    plan = {"resources": [BUCKET]}
    ev = engine.evaluate(plan)
    prov = ev["provenance"]
    assert set(prov) >= {"plan_sha256", "requirements_sha256", "rules_sha256", "engine_version", "report_sha256"}
    assert verify_report(ev)
    ev["results"][0]["result"] = "PASSED" if ev["results"][0]["result"] == "FAILED" else "FAILED"
    assert not verify_report(ev)
    other = engine.evaluate({"resources": [res("aws_s3_bucket", "b", bucket="other")]})
    assert other["provenance"]["plan_sha256"] != prov["plan_sha256"]


def test_scope_statement_and_typed_sources(engine):
    ev = engine.evaluate({"resources": [BUCKET]})
    assert "not a determination of legal" in ev["scope_statement"]
    f = next(r for r in ev["results"] if r["policy_id"] == "POL-013") if any(
        r["policy_id"] == "POL-013" for r in ev["results"]) else ev["results"][0]
    assert all({"type", "ref", "mapping"} <= set(s) for s in f["sources"])
