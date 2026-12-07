"""Core Policy-as-Code evaluation engine.

Loads the requirement catalogue, walks the resources of a Terraform plan,
dispatches each resource to the registered checks and emits traceable,
input-bound findings.

Design features:
  * PlanModel: robust loading + cross-resource reference resolution;
  * extended resource coverage (inline IAM policies, standalone SG rules);
  * every finding carries typed sources (law / regulation / standard /
    benchmark / internal policy) and a mapping strength;
  * every report carries a provenance block binding it to the SHA-256 of the
    plan, the requirement catalogue and the rule code, plus a digest of the
    report itself, so an auditor can detect substitution or modification;
  * an explicit scope statement: PASS/FAIL describe the declared configuration
    against a technical control, not legal compliance.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from policies import (
    encryption_policies,
    iam_policies,
    logging_policies,
    network_policies,
    s3_policies,
)
from policies.plan_model import PlanModel, load_plan as _load_plan

ENGINE_VERSION = "tcac-2.1.0"
EVIDENCE_SCHEMA = "tcac-evidence/3"

# Verdicts. A rule returns True (PASSED), False (FAILED) or one of the two strings below.
PASSED, FAILED = "PASSED", "FAILED"
NOT_APPLICABLE = "NOT_APPLICABLE"   # no resource of a type the rule targets exists in the plan
INDETERMINATE = "INDETERMINATE"     # the plan alone cannot decide (e.g. an unresolvable reference)
VERDICTS = (PASSED, FAILED, INDETERMINATE, NOT_APPLICABLE)
# CLI exit status: 0 = no FAILED and no INDETERMINATE; 1 = at least one FAILED;
# 2 = no FAILED but at least one INDETERMINATE (needs human review; a pipeline may block or warn).
EXIT_CODES = {PASSED: 0, NOT_APPLICABLE: 0, FAILED: 1, INDETERMINATE: 2}
SCOPE_STATEMENT = ("Results describe whether the declared Terraform configuration satisfies each "
                   "technical control. They are technical evidence that can support an audit; they are "
                   "not a determination of legal or regulatory compliance.")

PolicyCheck = Callable[[Dict[str, Any], Dict[str, Any]], List[tuple]]
PLAN_SCOPE = "__plan__"

TAGGABLE_TYPES = [
    "aws_s3_bucket", "aws_cloudtrail", "aws_security_group", "aws_iam_policy", "aws_iam_role",
    "aws_ebs_volume", "aws_db_instance", "aws_kms_key", "aws_instance",
]


@dataclass
class Finding:
    """A single traceable compliance finding."""

    requirement_id: str
    policy_id: str
    source_framework: str
    legal_or_policy_clause: str
    technical_control: str
    resource: str
    result: str  # PASSED | FAILED | INDETERMINATE | NOT_APPLICABLE
    severity: str
    reason: str
    remediation: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    sources: List[Dict[str, Any]] = field(default_factory=list)


def canonical_json(obj: Any) -> bytes:
    """Canonical serialisation used for every digest: JSON with keys sorted at every level,
    no insignificant whitespace (separators ',' and ':'), non-ASCII escaped as \\uXXXX
    (ensure_ascii), UTF-8 bytes. Digests are therefore independent of key order, indentation
    and the file encoding of the input (UTF-8 or UTF-16 plans give the same plan_sha256)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      default=str).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def _as_list(x: Any) -> List[str]:
    if x is None:
        return []
    return [x] if isinstance(x, str) else list(x)


class PolicyEngine:
    """Evaluate a Terraform plan against the mapped Policy-as-Code rules."""

    POLICY_REGISTRY: Dict[str, Dict[str, Any]] = {
        "POL-001": {"resource_types": ["aws_s3_bucket"], "check": s3_policies.check_encryption,
                    "description": "Deny S3 buckets without declared server-side encryption."},
        "POL-002": {"resource_types": ["aws_s3_bucket"], "check": s3_policies.check_public_access,
                    "description": "Deny S3 buckets with public ACLs or without a complete public-access block."},
        "POL-003": {"resource_types": TAGGABLE_TYPES, "check": s3_policies.check_required_tags,
                    "description": "Deny resources without required tags."},
        "POL-004": {"resource_types": iam_policies.IAM_POLICY_TYPES, "check": iam_policies.check_wildcard_admin,
                    "description": "Deny IAM policy documents with wildcard admin permissions."},
        "POL-005": {"resource_types": [PLAN_SCOPE], "check": logging_policies.check_audit_logging_enabled,
                    "description": "Deny plans without an enabled multi-region CloudTrail."},
        "POL-006": {"resource_types": ["aws_s3_bucket"], "check": s3_policies.check_versioning,
                    "description": "Deny S3 buckets without versioning enabled."},
        "POL-007": {"resource_types": ["aws_s3_bucket"], "check": s3_policies.check_access_logging,
                    "description": "Deny S3 buckets without server-access logging."},
        "POL-008": {"resource_types": network_policies.SG_TYPES,
                    "check": network_policies.check_no_public_admin_ports,
                    "description": "Deny SSH/RDP ingress from the public internet."},
        "POL-009": {"resource_types": network_policies.SG_TYPES,
                    "check": network_policies.check_no_wide_open_ingress,
                    "description": "Deny public ingress on all ports / all protocols."},
        "POL-010": {"resource_types": ["aws_iam_access_key"], "check": iam_policies.check_no_static_access_keys,
                    "description": "Deny long-lived static IAM access keys in code."},
        "POL-011": {"resource_types": iam_policies.IAM_POLICY_TYPES,
                    "check": iam_policies.check_privilege_escalation,
                    "description": "Deny privilege-escalation actions on Resource='*'."},
        "POL-012": {"resource_types": ["aws_ebs_volume"], "check": encryption_policies.check_ebs_encrypted,
                    "description": "Deny unencrypted EBS volumes."},
        "POL-013": {"resource_types": ["aws_db_instance"], "check": encryption_policies.check_rds_encrypted,
                    "description": "Deny unencrypted RDS database instances."},
        "POL-014": {"resource_types": [PLAN_SCOPE], "check": logging_policies.check_log_file_validation,
                    "description": "Deny CloudTrails without log-file validation."},
        "POL-015": {"resource_types": ["aws_s3_bucket"], "check": s3_policies.check_tls_enforced,
                    "description": "Deny S3 buckets without a TLS-enforcement bucket policy."},
    }

    REQUIRED_TAGS = ["Owner", "Environment", "DataClassification"]

    def __init__(self, requirements: Dict[str, Any]):
        self.catalogue = requirements
        self.catalogue_sha256 = canonical_sha256(requirements)
        # Mapping cardinality: a requirement may name one rule (mapped_policy_id: POL-x) or several
        # (mapped_policy_id: [POL-x, POL-y]); several requirements may name the same rule. The engine
        # therefore stores rule -> [requirements] and emits one finding per (requirement, rule, resource).
        self.requirements_by_policy: Dict[str, List[Dict[str, Any]]] = {}
        for req_id, req in requirements.get("requirements", {}).items():
            req_copy = dict(req)
            req_copy["requirement_id"] = req_id
            for pid in _as_list(req.get("mapped_policy_id")):
                self.requirements_by_policy.setdefault(pid, []).append(req_copy)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def extract_resources(plan: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Backward-compatible accessor used by tests and the dashboard."""
        return PlanModel(plan).resources

    _RULES_SHA256: Optional[str] = None

    @classmethod
    def rules_sha256(cls) -> str:
        """SHA-256 over the rule and plan-model source code (computed once per process)."""
        if cls._RULES_SHA256 is None:
            cls._RULES_SHA256 = cls._compute_rules_sha256()
        return cls._RULES_SHA256

    @classmethod
    def _compute_rules_sha256(cls) -> str:
        from policies import plan_model
        # rule modules plus the whole plan-model module (loader, reference resolution, PlanModel)
        mods = [s3_policies, iam_policies, logging_policies, network_policies, encryption_policies, plan_model]
        src = "".join(inspect.getsource(m) for m in mods)
        return hashlib.sha256(src.encode("utf-8")).hexdigest()

    @staticmethod
    def _verdict(outcome: Any) -> str:
        if outcome is True:
            return PASSED
        if outcome is False:
            return FAILED
        if outcome in (INDETERMINATE, NOT_APPLICABLE):
            return outcome
        raise ValueError(f"invalid rule outcome {outcome!r}")

    def _build_findings(self, policy_id: str, resource_address: str, outcome: Any,
                        reason: str, evidence: Dict[str, Any]) -> List[Finding]:
        out = []
        for req in self.requirements_by_policy.get(policy_id, []):
            out.append(Finding(
                requirement_id=req["requirement_id"], policy_id=policy_id,
                source_framework=req["source_framework"],
                legal_or_policy_clause=req["legal_or_policy_clause"],
                technical_control=req["technical_control"], resource=resource_address,
                result=self._verdict(outcome), severity=req["severity"], reason=reason,
                remediation=req["remediation"], evidence=evidence,
                sources=list(req.get("sources", [])),
            ))
        return out

    # ------------------------------------------------------------------- public
    def evaluate(self, plan: Dict[str, Any]) -> Dict[str, Any]:
        model = PlanModel(plan)
        resources = model.resources
        ctx = {"resources": resources, "raw": plan, "required_tags": self.REQUIRED_TAGS, "model": model}
        findings: List[Finding] = []

        for policy_id, spec in self.POLICY_REGISTRY.items():
            if policy_id not in self.requirements_by_policy:
                continue
            check_fn: PolicyCheck = spec["check"]
            types = spec["resource_types"]
            if PLAN_SCOPE in types:
                # plan-scoped rule: evaluated once on the whole plan model M (Algorithm 1, line 4)
                for outcome, reason, ev in check_fn({"address": "plan"}, ctx):
                    findings += self._build_findings(policy_id, "plan", outcome, reason, ev)
                continue
            matched = False
            for r in resources:
                if r.get("type") not in types:
                    continue
                if r.get("type") == "aws_security_group_rule" and (r.get("values") or {}).get("type") != "ingress":
                    continue
                matched = True
                for outcome, reason, ev in check_fn(r, ctx):
                    findings += self._build_findings(policy_id, r.get("address"), outcome, reason, ev)
            if not matched:
                # absence of an applicable resource is not evidence of conformance
                findings += self._build_findings(policy_id, "n/a", NOT_APPLICABLE,
                                                 f"No applicable resources of type {types} found in plan.",
                                                 {"applicable_resources": 0})
        return self._build_report(findings, plan)

    # ------------------------------------------------------------------- report
    def _build_report(self, findings: List[Finding], plan: Dict[str, Any]) -> Dict[str, Any]:
        counts = {v: sum(1 for f in findings if f.result == v) for v in VERDICTS}
        overall = FAILED if counts[FAILED] else (INDETERMINATE if counts[INDETERMINATE] else PASSED)
        now = datetime.now(timezone.utc)
        report = {
            "scan_id": f"SCAN-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}",
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overall_result": overall,
            "summary": {"total_checks": len(findings), "passed": counts[PASSED], "failed": counts[FAILED],
                        "indeterminate": counts[INDETERMINATE], "not_applicable": counts[NOT_APPLICABLE]},
            "scope_statement": SCOPE_STATEMENT,
            "results": [asdict(f) for f in findings],
        }
        prov = {
            "evidence_schema": EVIDENCE_SCHEMA,
            "engine_version": ENGINE_VERSION,
            "plan_sha256": canonical_sha256(plan),
            "terraform_version": plan.get("terraform_version"),
            "requirements_sha256": self.catalogue_sha256,
            "catalogue_version": self.catalogue.get("catalogue_version"),
            "rules_sha256": self.rules_sha256(),
        }
        report["provenance"] = prov
        # report_sha256 covers the whole report except the report_sha256 field itself (it is added
        # after hashing) and except an optional detached "signature" block added by sign_report().
        prov["report_sha256"] = canonical_sha256(report)
        return report


def load_plan(path: str) -> Dict[str, Any]:
    return _load_plan(path)


def _report_body(report: Dict[str, Any]) -> Dict[str, Any]:
    body = {k: v for k, v in report.items() if k != "signature"}
    prov = dict(body.get("provenance") or {})
    prov.pop("report_sha256", None)
    body["provenance"] = prov
    return body


def verify_report(report: Dict[str, Any]) -> bool:
    """Recompute the report digest. Detects any change to a report whose report_sha256 was not
    also recomputed; an attacker who can rewrite both is detected only by sign_report()/
    verify_signature() or by comparing with a digest held in trusted storage."""
    claimed = (report.get("provenance") or {}).get("report_sha256")
    return claimed is not None and canonical_sha256(_report_body(report)) == claimed


# ----------------------------------------------------------------------------- signing
def sign_report(report: Dict[str, Any], private_key_pem: bytes, key_id: str = "") -> Dict[str, Any]:
    """Attach an Ed25519 signature over the canonical report body (report_sha256 included).
    Requires the `cryptography` package. The private key must be held outside the pipeline
    workspace (e.g. a CI secret or KMS); the signature authenticates the producer only as far as
    that key is protected."""
    from cryptography.hazmat.primitives import serialization
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    signed = {k: v for k, v in report.items() if k != "signature"}
    sig = key.sign(canonical_json(signed))
    report["signature"] = {"alg": "Ed25519", "key_id": key_id, "value": sig.hex(),
                           "signed_content": "canonical_json(report without 'signature')"}
    return report


def verify_signature(report: Dict[str, Any], public_key_pem: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    sig = report.get("signature") or {}
    if sig.get("alg") != "Ed25519" or not sig.get("value"):
        return False
    pub = serialization.load_pem_public_key(public_key_pem)
    signed = {k: v for k, v in report.items() if k != "signature"}
    try:
        pub.verify(bytes.fromhex(sig["value"]), canonical_json(signed))
    except (InvalidSignature, ValueError):
        return False
    return verify_report(report)
