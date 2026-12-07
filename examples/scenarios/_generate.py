"""Generate the scenario plan files + manifest.

Each scenario starts from a *fully compliant* baseline and toggles exactly
one violation, so a scan demonstrates that policy in isolation. A couple
of multi-violation scenarios are included for breadth.

Run:    python examples/scenarios/_generate.py
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Callable, Dict, List

OUT_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = OUT_DIR / "manifest.json"


# --------------------------------------------------------- fully-compliant base
def baseline_plan() -> Dict[str, Any]:
    common_tags = {
        "Owner": "platform@acme.com",
        "Environment": "prod",
        "DataClassification": "Confidential",
    }
    return {
        "format_version": "1.2",
        "terraform_version": "1.6.0",
        "resources": [
            {
                "address": "aws_s3_bucket.data",
                "type": "aws_s3_bucket",
                "name": "data",
                "values": {
                    "bucket": "acme-data-prod",
                    "acl": "private",
                    "server_side_encryption_configuration": [
                        {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]}
                    ],
                    "tags": common_tags,
                },
            },
            {
                "address": "aws_s3_bucket_public_access_block.data",
                "type": "aws_s3_bucket_public_access_block",
                "name": "data",
                "values": {
                    "bucket": "acme-data-prod",
                    "block_public_acls": True, "block_public_policy": True,
                    "ignore_public_acls": True, "restrict_public_buckets": True,
                },
            },
            {
                "address": "aws_s3_bucket_versioning.data",
                "type": "aws_s3_bucket_versioning",
                "name": "data",
                "values": {
                    "bucket": "acme-data-prod",
                    "versioning_configuration": [{"status": "Enabled"}],
                },
            },
            {
                "address": "aws_s3_bucket_logging.data",
                "type": "aws_s3_bucket_logging",
                "name": "data",
                "values": {"bucket": "acme-data-prod", "target_bucket": "acme-logs-prod"},
            },
            {
                "address": "aws_s3_bucket_policy.data",
                "type": "aws_s3_bucket_policy",
                "name": "data",
                "values": {
                    "bucket": "acme-data-prod",
                    "policy": json.dumps({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "DenyInsecureTransport", "Effect": "Deny",
                            "Principal": "*", "Action": "s3:*",
                            "Resource": ["arn:aws:s3:::acme-data-prod", "arn:aws:s3:::acme-data-prod/*"],
                            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                        }],
                    }),
                },
            },
            {
                "address": "aws_iam_policy.scoped",
                "type": "aws_iam_policy",
                "name": "scoped",
                "values": {
                    "name": "scoped-read",
                    "policy": json.dumps({
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "ScopedRead", "Effect": "Allow",
                            "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::acme-data-prod/*"],
                        }],
                    }),
                    "tags": common_tags,
                },
            },
            {
                "address": "aws_cloudtrail.audit",
                "type": "aws_cloudtrail",
                "name": "audit",
                "values": {
                    "name": "org-audit-trail",
                    "enable_logging": True, "is_multi_region_trail": True,
                    "enable_log_file_validation": True,
                    "tags": common_tags,
                },
            },
            {
                "address": "aws_security_group.app",
                "type": "aws_security_group",
                "name": "app",
                "values": {
                    "name": "app-sg",
                    "ingress": [{
                        "from_port": 443, "to_port": 443, "protocol": "tcp",
                        "cidr_blocks": ["10.0.0.0/16"],
                    }],
                    "tags": common_tags,
                },
            },
            {
                "address": "aws_ebs_volume.data",
                "type": "aws_ebs_volume",
                "name": "data",
                "values": {"size": 100, "encrypted": True, "tags": common_tags},
            },
            {
                "address": "aws_db_instance.app",
                "type": "aws_db_instance",
                "name": "app",
                "values": {
                    "engine": "postgres", "storage_encrypted": True,
                    "tags": common_tags,
                },
            },
        ],
    }


# ---------------------------------------------------------------- transformations
def break_(target: str, mutator: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
    """Apply mutator to the resource whose address == target."""
    def _apply(plan: Dict[str, Any]) -> None:
        for r in plan["resources"]:
            if r["address"] == target:
                mutator(r)
                return
        raise KeyError(f"No resource with address {target!r}")
    return _apply


def drop(target: str) -> Callable[[Dict[str, Any]], None]:
    def _apply(plan: Dict[str, Any]) -> None:
        plan["resources"] = [r for r in plan["resources"] if r["address"] != target]
    return _apply


def add(new_resource: Dict[str, Any]) -> Callable[[Dict[str, Any]], None]:
    def _apply(plan: Dict[str, Any]) -> None:
        plan["resources"].append(new_resource)
    return _apply


def compose(*fns: Callable[[Dict[str, Any]], None]) -> Callable[[Dict[str, Any]], None]:
    def _apply(plan: Dict[str, Any]) -> None:
        for fn in fns:
            fn(plan)
    return _apply


# ---------------------------------------------------------------- scenarios
SCENARIOS: List[Dict[str, Any]] = [
    # ---- Baselines ----
    {
        "file": "00_baseline_compliant.json",
        "name": "Baseline — fully compliant",
        "description": "Every resource is configured to satisfy every active policy.",
        "expected_failed_policies": [],
        "mutate": lambda p: None,
    },
    {
        "file": "01_baseline_all_broken.json",
        "name": "Baseline — fully broken",
        "description": "Maximally non-compliant: every policy should fail at least once.",
        # NOTE: POL-014 (log-file validation) only applies when at least one
        # CloudTrail exists. Removing the trail entirely is owned by POL-005,
        # so POL-014 correctly passes here ("no trails present, n/a").
        "expected_failed_policies": [
            "POL-001", "POL-002", "POL-003", "POL-004", "POL-005", "POL-006",
            "POL-007", "POL-008", "POL-009", "POL-010", "POL-011", "POL-012",
            "POL-013", "POL-015",
        ],
        "mutate": compose(
            break_("aws_s3_bucket.data", lambda r: r["values"].pop("server_side_encryption_configuration", None)),
            break_("aws_s3_bucket.data", lambda r: r["values"].__setitem__("acl", "public-read-write")),
            break_("aws_s3_bucket.data", lambda r: r["values"].__setitem__("tags", {})),
            drop("aws_s3_bucket_public_access_block.data"),
            drop("aws_s3_bucket_versioning.data"),
            drop("aws_s3_bucket_logging.data"),
            drop("aws_s3_bucket_policy.data"),
            break_("aws_iam_policy.scoped", lambda r: r["values"].__setitem__("policy", json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"},
                    {"Sid": "Esc",  "Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                ],
            }))),
            drop("aws_cloudtrail.audit"),
            add({"address": "aws_iam_access_key.dev", "type": "aws_iam_access_key", "name": "dev",
                 "values": {"user": "dev-user"}}),
            break_("aws_security_group.app", lambda r: r["values"].__setitem__("ingress", [
                {"from_port": 0, "to_port": 65535, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]},
                {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
            ])),
            break_("aws_ebs_volume.data", lambda r: r["values"].__setitem__("encrypted", False)),
            break_("aws_db_instance.app", lambda r: r["values"].__setitem__("storage_encrypted", False)),
        ),
    },

    # ---- Single-violation scenarios (one per policy) ----
    {
        "file": "02_pol001_s3_unencrypted.json",
        "name": "POL-001 — S3 bucket without server-side encryption",
        "description": "Encryption configuration removed from the data bucket.",
        "expected_failed_policies": ["POL-001"],
        "mutate": break_("aws_s3_bucket.data",
                         lambda r: r["values"].pop("server_side_encryption_configuration", None)),
    },
    {
        "file": "03_pol002_s3_public_acl.json",
        "name": "POL-002 — S3 bucket with public ACL",
        "description": "Bucket ACL set to public-read-write and public access block removed.",
        "expected_failed_policies": ["POL-002"],
        "mutate": compose(
            break_("aws_s3_bucket.data", lambda r: r["values"].__setitem__("acl", "public-read-write")),
            drop("aws_s3_bucket_public_access_block.data"),
        ),
    },
    {
        "file": "04_pol003_missing_tags.json",
        "name": "POL-003 — Resource missing required tags",
        "description": "Security group has no tags at all.",
        "expected_failed_policies": ["POL-003"],
        "mutate": break_("aws_security_group.app", lambda r: r["values"].__setitem__("tags", {})),
    },
    {
        "file": "05_pol004_wildcard_admin.json",
        "name": "POL-004 — IAM policy grants wildcard admin",
        "description": "Inline IAM policy allows Action='*' on Resource='*'. Action='*' also grants every privilege-escalation action on Resource='*', so REQ-011 is violated as well.",
        "expected_failed_policies": ["POL-004", "POL-011"],
        "mutate": break_("aws_iam_policy.scoped", lambda r: r["values"].__setitem__("policy", json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"}],
        }))),
    },
    {
        "file": "06_pol005_no_cloudtrail.json",
        "name": "POL-005 — No CloudTrail defined",
        "description": "The audit-trail resource has been removed.",
        # POL-014 passes here ("no trails present"); the missing-trail case is
        # owned exclusively by POL-005, so the policies do not double-report.
        "expected_failed_policies": ["POL-005"],
        "mutate": drop("aws_cloudtrail.audit"),
    },
    {
        "file": "07_pol006_no_versioning.json",
        "name": "POL-006 — S3 versioning not enabled",
        "description": "The aws_s3_bucket_versioning sibling is missing.",
        "expected_failed_policies": ["POL-006"],
        "mutate": drop("aws_s3_bucket_versioning.data"),
    },
    {
        "file": "08_pol007_no_access_logging.json",
        "name": "POL-007 — S3 access logging not enabled",
        "description": "The aws_s3_bucket_logging sibling is missing.",
        "expected_failed_policies": ["POL-007"],
        "mutate": drop("aws_s3_bucket_logging.data"),
    },
    {
        "file": "09_pol008_ssh_open_world.json",
        "name": "POL-008 — SSH open to 0.0.0.0/0",
        "description": "Security group ingress allows port 22 from any IP.",
        "expected_failed_policies": ["POL-008"],
        "mutate": break_("aws_security_group.app", lambda r: r["values"].__setitem__("ingress", [
            {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
        ])),
    },
    {
        "file": "10_pol008_rdp_open_world.json",
        "name": "POL-008 — RDP open to 0.0.0.0/0",
        "description": "Security group ingress allows port 3389 from any IP.",
        "expected_failed_policies": ["POL-008"],
        "mutate": break_("aws_security_group.app", lambda r: r["values"].__setitem__("ingress", [
            {"from_port": 3389, "to_port": 3389, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
        ])),
    },
    {
        "file": "11_pol009_wide_open_ingress.json",
        "name": "POL-009 — Wide-open ingress (all ports, all protocols)",
        "description": "Security group allows protocol -1, port 0-65535 from 0.0.0.0/0. POL-008 also fires because the wide-open range subsumes SSH/RDP.",
        "expected_failed_policies": ["POL-008", "POL-009"],
        "mutate": break_("aws_security_group.app", lambda r: r["values"].__setitem__("ingress", [
            {"from_port": 0, "to_port": 65535, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]},
        ])),
    },
    {
        "file": "12_pol010_static_access_key.json",
        "name": "POL-010 — Long-lived IAM access key in code",
        "description": "An aws_iam_access_key resource has been added for a human user.",
        "expected_failed_policies": ["POL-010"],
        "mutate": add({
            "address": "aws_iam_access_key.dev", "type": "aws_iam_access_key", "name": "dev",
            "values": {"user": "dev-user"},
        }),
    },
    {
        "file": "13_pol011_priv_escalation.json",
        "name": "POL-011 — Privilege-escalation IAM policy",
        "description": "Policy grants iam:PassRole on Resource='*'.",
        "expected_failed_policies": ["POL-011"],
        "mutate": break_("aws_iam_policy.scoped", lambda r: r["values"].__setitem__("policy", json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "PassAnyRole", "Effect": "Allow",
                "Action": ["iam:PassRole"], "Resource": "*",
            }],
        }))),
    },
    {
        "file": "14_pol012_ebs_unencrypted.json",
        "name": "POL-012 — EBS volume not encrypted",
        "description": "encrypted=false on the data volume.",
        "expected_failed_policies": ["POL-012"],
        "mutate": break_("aws_ebs_volume.data", lambda r: r["values"].__setitem__("encrypted", False)),
    },
    {
        "file": "15_pol013_rds_unencrypted.json",
        "name": "POL-013 — RDS storage not encrypted",
        "description": "storage_encrypted=false on the application database.",
        "expected_failed_policies": ["POL-013"],
        "mutate": break_("aws_db_instance.app", lambda r: r["values"].__setitem__("storage_encrypted", False)),
    },
    {
        "file": "16_pol014_no_log_validation.json",
        "name": "POL-014 — CloudTrail without log-file validation",
        "description": "enable_log_file_validation=false on the audit trail.",
        "expected_failed_policies": ["POL-014"],
        "mutate": break_("aws_cloudtrail.audit",
                         lambda r: r["values"].__setitem__("enable_log_file_validation", False)),
    },
    {
        "file": "17_pol015_no_tls_policy.json",
        "name": "POL-015 — Bucket policy does not enforce TLS",
        "description": "aws_s3_bucket_policy sibling is removed; non-TLS allowed.",
        "expected_failed_policies": ["POL-015"],
        "mutate": drop("aws_s3_bucket_policy.data"),
    },

    # ---- Multi-violation combo scenarios ----
    {
        "file": "18_combo_public_unencrypted_bucket.json",
        "name": "Combo — Public, unencrypted, untagged bucket",
        "description": "Classic catastrophic misconfiguration: public ACL + no encryption + no tags.",
        "expected_failed_policies": ["POL-001", "POL-002", "POL-003"],
        "mutate": compose(
            break_("aws_s3_bucket.data", lambda r: r["values"].pop("server_side_encryption_configuration", None)),
            break_("aws_s3_bucket.data", lambda r: r["values"].__setitem__("acl", "public-read")),
            break_("aws_s3_bucket.data", lambda r: r["values"].__setitem__("tags", {"Owner": "x"})),
            drop("aws_s3_bucket_public_access_block.data"),
        ),
    },
    {
        "file": "19_combo_network_exposure.json",
        "name": "Combo — Network exposure (SSH + wide-open)",
        "description": "SG exposes SSH AND has a wide-open ingress rule.",
        "expected_failed_policies": ["POL-008", "POL-009"],
        "mutate": break_("aws_security_group.app", lambda r: r["values"].__setitem__("ingress", [
            {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
            {"from_port": 0, "to_port": 65535, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]},
        ])),
    },
    {
        "file": "20_combo_audit_gaps.json",
        "name": "Combo — Audit gaps (no trail + static keys)",
        "description": "Both audit-related policies fail: no CloudTrail and a static access key exists.",
        "expected_failed_policies": ["POL-005", "POL-010"],
        "mutate": compose(
            drop("aws_cloudtrail.audit"),
            add({"address": "aws_iam_access_key.ops", "type": "aws_iam_access_key", "name": "ops",
                 "values": {"user": "ops-user"}}),
        ),
    },
    {
        "file": "21_combo_data_protection_gaps.json",
        "name": "Combo — Data protection gaps",
        "description": "Unencrypted EBS + unencrypted RDS + bucket missing TLS enforcement.",
        "expected_failed_policies": ["POL-012", "POL-013", "POL-015"],
        "mutate": compose(
            break_("aws_ebs_volume.data", lambda r: r["values"].__setitem__("encrypted", False)),
            break_("aws_db_instance.app", lambda r: r["values"].__setitem__("storage_encrypted", False)),
            drop("aws_s3_bucket_policy.data"),
        ),
    },
]


def main() -> None:
    manifest_entries = []

    for sc in SCENARIOS:
        plan = baseline_plan()
        sc["mutate"](plan)
        path = OUT_DIR / sc["file"]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(plan, fh, indent=2)
        manifest_entries.append({
            "file": sc["file"],
            "name": sc["name"],
            "description": sc["description"],
            "expected_failed_policies": sc["expected_failed_policies"],
        })

    with open(MANIFEST_PATH, "w", encoding="utf-8") as fh:
        json.dump({"scenarios": manifest_entries}, fh, indent=2)

    print(f"Wrote {len(SCENARIOS)} scenarios to {OUT_DIR}")
    print(f"Manifest: {MANIFEST_PATH}")


if __name__ == "__main__":
    main()
