"""E2 — Independently specified edge-case suite.

Written from the *requirement/control text* in config/requirements.yaml and the
Terraform/AWS resource semantics, BEFORE any change to the policy code
(development batch A; batch B is held out). Each case is a small plan in the
canonical `terraform show -json` shape (planned_values + configuration), and
declares the expected verdict for ONE (policy, resource) pair.

Output: examples/edge_cases/<id>.json + examples/edge_cases/edge_manifest.json
"""
from __future__ import annotations

import codecs
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "examples" / "edge_cases"
OUT.mkdir(parents=True, exist_ok=True)


def plan(resources, config_refs=None, child=None):
    """resources: list of (type, name, values). config_refs: {address: {attr: [refs]}}"""
    config_refs = config_refs or {}
    pv = []
    cfg = []
    for t, n, v in resources:
        addr = f"{t}.{n}"
        pv.append({"address": addr, "mode": "managed", "type": t, "name": n, "values": v})
        exprs = {k: {"references": refs} for k, refs in config_refs.get(addr, {}).items()}
        cfg.append({"address": addr, "mode": "managed", "type": t, "name": n, "expressions": exprs})
    root = {"resources": pv}
    croot = {"resources": cfg}
    if child:
        cname, cres = child
        root["child_modules"] = [{
            "address": f"module.{cname}",
            "resources": [{"address": f"module.{cname}.{t}.{n}", "mode": "managed", "type": t,
                           "name": n, "values": v} for t, n, v in cres]}]
        croot["module_calls"] = {cname: {"source": "./m", "module": {"resources": [
            {"address": f"{t}.{n}", "mode": "managed", "type": t, "name": n, "expressions": {}}
            for t, n, _ in cres]}}}
    return {"format_version": "1.2", "terraform_version": "1.6.0",
            "planned_values": {"root_module": root},
            "configuration": {"root_module": croot}}


def pol(*stmts):
    return json.dumps({"Version": "2012-10-17", "Statement": list(stmts) if len(stmts) != 1 else stmts[0]})


def pol_list(*stmts):
    return json.dumps({"Version": "2012-10-17", "Statement": list(stmts)})


BUCKET = ("aws_s3_bucket", "b", {"bucket": "edge-bucket"})
SG = lambda ingress: ("aws_security_group", "sg", {"name": "sg", "ingress": ingress})
ING = lambda fp, tp, proto="tcp", v4=None, v6=None: {
    "from_port": fp, "to_port": tp, "protocol": proto,
    "cidr_blocks": v4 or [], "ipv6_cidr_blocks": v6 or []}
TLS_DENY = {"Sid": "DenyHTTP", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
            "Resource": ["arn:aws:s3:::edge-bucket", "arn:aws:s3:::edge-bucket/*"],
            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
REF_B = ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]
FULL_PAB = {"block_public_acls": True, "block_public_policy": True,
            "ignore_public_acls": True, "restrict_public_buckets": True}

CASES = [
    # ---------------- POL-008 admin ports ----------------
    ("e01", "POL-008", "aws_security_group.sg", "FAILED", "SSH inside port range 20-25 open to 0.0.0.0/0",
     plan([SG([ING(20, 25, v4=["0.0.0.0/0"])])])),
    ("e02", "POL-008", "aws_security_group.sg", "FAILED", "SSH open to ::/0 (IPv6)",
     plan([SG([ING(22, 22, v6=["::/0"])])])),
    ("e03", "POL-008", "aws_security_group.sg", "PASSED", "SSH restricted to 10.0.0.0/8",
     plan([SG([ING(22, 22, v4=["10.0.0.0/8"])])])),
    ("e04", "POL-008", "aws_security_group_rule.r", "FAILED", "RDP via standalone aws_security_group_rule",
     plan([SG([]), ("aws_security_group_rule", "r", {"type": "ingress", "from_port": 3389, "to_port": 3389,
                                                     "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]})])),
    ("e05", "POL-008", "aws_vpc_security_group_ingress_rule.r", "FAILED",
     "SSH via aws_vpc_security_group_ingress_rule (provider v5 style)",
     plan([SG([]), ("aws_vpc_security_group_ingress_rule", "r", {"from_port": 22, "to_port": 22,
                                                                  "ip_protocol": "tcp", "cidr_ipv4": "0.0.0.0/0"})])),
    ("e06", "POL-008", "aws_security_group_rule.r", "PASSED", "Egress rule on port 22 to 0.0.0.0/0 is not ingress",
     plan([SG([]), ("aws_security_group_rule", "r", {"type": "egress", "from_port": 22, "to_port": 22,
                                                     "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]})])),
    ("e07", "POL-008", "aws_security_group.sg", "FAILED",
     "All-traffic rule (protocol -1, ports 0-0 as Terraform encodes it) exposes SSH/RDP",
     plan([SG([ING(0, 0, proto="-1", v4=["0.0.0.0/0"])])])),
    # ---------------- POL-009 wide-open ingress ----------------
    ("e08", "POL-009", "aws_security_group.sg", "FAILED", "protocol -1, ports 0-0, 0.0.0.0/0",
     plan([SG([ING(0, 0, proto="-1", v4=["0.0.0.0/0"])])])),
    ("e09", "POL-009", "aws_security_group.sg", "FAILED", "tcp 0-65535 from ::/0",
     plan([SG([ING(0, 65535, v6=["::/0"])])])),
    ("e10", "POL-009", "aws_security_group.sg", "PASSED", "tcp 443 from 0.0.0.0/0 (public web, allowed)",
     plan([SG([ING(443, 443, v4=["0.0.0.0/0"])])])),
    ("e11", "POL-009", "aws_security_group_rule.r", "FAILED", "standalone all-traffic ingress rule",
     plan([SG([]), ("aws_security_group_rule", "r", {"type": "ingress", "from_port": 0, "to_port": 0,
                                                     "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"]})])),
    # ---------------- POL-004 wildcard admin ----------------
    ("e12", "POL-004", "aws_iam_policy.p", "FAILED", "Action/Resource as plain strings",
     plan([("aws_iam_policy", "p", {"policy": pol({"Effect": "Allow", "Action": "*", "Resource": "*"})})])),
    ("e13", "POL-004", "aws_iam_policy.p", "FAILED", "Statement given as single object, lists of '*'",
     plan([("aws_iam_policy", "p", {"policy": pol({"Effect": "Allow", "Action": ["*"], "Resource": ["*"]})})])),
    ("e14", "POL-004", "aws_iam_role_policy.p", "FAILED", "Inline role policy with *:*",
     plan([("aws_iam_role_policy", "p", {"role": "r", "policy": pol_list({"Effect": "Allow", "Action": "*", "Resource": "*"})})])),
    ("e15", "POL-004", "aws_iam_user_policy.p", "FAILED", "Inline user policy with *:*",
     plan([("aws_iam_user_policy", "p", {"user": "u", "policy": pol_list({"Effect": "Allow", "Action": "*", "Resource": "*"})})])),
    ("e16", "POL-004", "aws_iam_group_policy.p", "FAILED", "Inline group policy with *:*",
     plan([("aws_iam_group_policy", "p", {"group": "g", "policy": pol_list({"Effect": "Allow", "Action": "*", "Resource": "*"})})])),
    ("e17", "POL-004", "aws_iam_policy.p", "PASSED", "Deny *:* is not a grant",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Deny", "Action": "*", "Resource": "*"})})])),
    ("e18", "POL-004", "aws_iam_policy.p", "PASSED", "s3:* on * is broad but not full admin",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})})])),
    # ---------------- POL-011 privilege escalation ----------------
    ("e19", "POL-011", "aws_iam_policy.p", "FAILED", "iam:* on * includes PassRole etc.",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "iam:*", "Resource": "*"})})])),
    ("e20", "POL-011", "aws_iam_policy.p", "FAILED", "* on * includes every escalation action",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "*", "Resource": "*"})})])),
    ("e21", "POL-011", "aws_iam_policy.p", "PASSED", "PassRole scoped to one role ARN",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "iam:PassRole",
                                                         "Resource": "arn:aws:iam::123456789012:role/app"})})])),
    ("e22", "POL-011", "aws_iam_policy.p", "FAILED", "Action wildcard iam:Pass* on *",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "iam:Pass*", "Resource": "*"})})])),
    ("e23", "POL-011", "aws_iam_policy.p", "FAILED", "Upper-case action name (IAM actions are case-insensitive)",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "IAM:PASSROLE", "Resource": "*"})})])),
    ("e24", "POL-011", "aws_iam_role_policy.p", "FAILED", "Inline role policy with iam:PassRole on *",
     plan([("aws_iam_role_policy", "p", {"role": "r", "policy": pol_list({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"})})])),
    # ---------------- POL-002 public access ----------------
    ("e25", "POL-002", "aws_s3_bucket.b", "PASSED",
     "Complete public-access block whose bucket is an unknown-at-plan reference to aws_s3_bucket.b",
     plan([BUCKET, ("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB))],
          {"aws_s3_bucket_public_access_block.pab": {"bucket": REF_B}})),
    ("e26", "POL-002", "aws_s3_bucket.b", "FAILED", "Public ACL set via separate aws_s3_bucket_acl, no PAB",
     plan([BUCKET, ("aws_s3_bucket_acl", "acl", {"acl": "public-read"})],
          {"aws_s3_bucket_acl.acl": {"bucket": REF_B}})),
    ("e27", "POL-002", "aws_s3_bucket.b", "FAILED", "PAB with block_public_policy=false",
     plan([BUCKET, ("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB, block_public_policy=False, bucket="edge-bucket"))])),
    ("e28", "POL-002", "aws_s3_bucket.b", "FAILED", "Complete PAB attached to a different bucket",
     plan([BUCKET, ("aws_s3_bucket", "other", {"bucket": "other-bucket"}),
           ("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB))],
          {"aws_s3_bucket_public_access_block.pab": {"bucket": ["aws_s3_bucket.other.id", "aws_s3_bucket.other"]}})),
    # ---------------- POL-001 encryption at rest ----------------
    ("e29", "POL-001", "aws_s3_bucket.b", "PASSED",
     "Encryption via aws_s3_bucket_server_side_encryption_configuration (provider >= v4), literal bucket",
     plan([BUCKET, ("aws_s3_bucket_server_side_encryption_configuration", "sse", {
         "bucket": "edge-bucket", "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]})])),
    ("e30", "POL-001", "aws_s3_bucket.b", "PASSED", "Same, bucket is an unknown-at-plan reference",
     plan([BUCKET, ("aws_s3_bucket_server_side_encryption_configuration", "sse", {
         "rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]})],
          {"aws_s3_bucket_server_side_encryption_configuration.sse": {"bucket": REF_B}})),
    ("e31", "POL-001", "aws_s3_bucket.b", "FAILED", "No encryption declared anywhere",
     plan([BUCKET])),
    # ---------------- POL-006 / 007 ----------------
    ("e32", "POL-006", "aws_s3_bucket.b", "FAILED", "Versioning resource with status Suspended",
     plan([BUCKET, ("aws_s3_bucket_versioning", "v", {"bucket": "edge-bucket",
                                                      "versioning_configuration": [{"status": "Suspended"}]})])),
    ("e33", "POL-006", "aws_s3_bucket.b", "PASSED", "Versioning Enabled, bucket is an unknown reference",
     plan([BUCKET, ("aws_s3_bucket_versioning", "v", {"versioning_configuration": [{"status": "Enabled"}]})],
          {"aws_s3_bucket_versioning.v": {"bucket": REF_B}})),
    ("e34", "POL-007", "aws_s3_bucket.b", "PASSED", "Access logging resource, bucket is an unknown reference",
     plan([BUCKET, ("aws_s3_bucket_logging", "l", {"target_bucket": "log-bucket"})],
          {"aws_s3_bucket_logging.l": {"bucket": REF_B}})),
    # ---------------- POL-015 TLS ----------------
    ("e35", "POL-015", "aws_s3_bucket.b", "PASSED", "TLS deny expressed with BoolIfExists",
     plan([BUCKET, ("aws_s3_bucket_policy", "p", {"bucket": "edge-bucket", "policy": pol_list(dict(
         TLS_DENY, Condition={"BoolIfExists": {"aws:SecureTransport": "false"}}))})])),
    ("e36", "POL-015", "aws_s3_bucket.b", "FAILED", "SecureTransport=false condition but Effect Allow",
     plan([BUCKET, ("aws_s3_bucket_policy", "p", {"bucket": "edge-bucket", "policy": pol_list(dict(TLS_DENY, Effect="Allow"))})])),
    ("e37", "POL-015", "aws_s3_bucket.b", "PASSED", "TLS deny policy, bucket is an unknown reference",
     plan([BUCKET, ("aws_s3_bucket_policy", "p", {"policy": pol_list(TLS_DENY)})],
          {"aws_s3_bucket_policy.p": {"bucket": REF_B}})),
    ("e38", "POL-015", "aws_s3_bucket.b", "PASSED", "Condition value is JSON boolean false",
     plan([BUCKET, ("aws_s3_bucket_policy", "p", {"bucket": "edge-bucket", "policy": pol_list(dict(
         TLS_DENY, Condition={"Bool": {"aws:SecureTransport": False}}))})])),
    # ---------------- Encryption: EBS / RDS ----------------
    ("e39", "POL-012", "aws_ebs_volume.v", "FAILED", "encrypted attribute omitted",
     plan([("aws_ebs_volume", "v", {"size": 10})])),
    ("e40", "POL-012", "aws_ebs_volume.v", "PASSED", "encrypted=true",
     plan([("aws_ebs_volume", "v", {"size": 10, "encrypted": True})])),
    ("e41", "POL-013", "aws_db_instance.d", "FAILED", "storage_encrypted omitted",
     plan([("aws_db_instance", "d", {"engine": "postgres"})])),
    ("e42", "POL-012", "module.data.aws_ebs_volume.v", "FAILED", "Unencrypted EBS inside a child module",
     plan([], child=("data", [("aws_ebs_volume", "v", {"size": 10, "encrypted": False})]))),
    # ---------------- Audit ----------------
    ("e43", "POL-005", "plan", "FAILED", "Multi-region trail with enable_logging=false",
     plan([("aws_cloudtrail", "t", {"name": "t", "enable_logging": False, "is_multi_region_trail": True,
                                    "enable_log_file_validation": True})])),
    ("e44", "POL-005", "plan", "PASSED", "Multi-region trail, enable_logging omitted (provider default true)",
     plan([("aws_cloudtrail", "t", {"name": "t", "is_multi_region_trail": True, "enable_log_file_validation": True})])),
    ("e45", "POL-014", "plan", "FAILED", "Two trails, one without log-file validation",
     plan([("aws_cloudtrail", "t1", {"name": "t1", "is_multi_region_trail": True, "enable_log_file_validation": True}),
           ("aws_cloudtrail", "t2", {"name": "t2", "is_multi_region_trail": False})])),
    ("e46", "POL-010", "aws_iam_access_key.k", "FAILED", "Static access key for an IAM user",
     plan([("aws_iam_access_key", "k", {"user": "alice"})])),
]

# Encoding-robustness cases: same content as e39 but serialised differently.
ENCODING_CASES = [
    ("e47", "POL-012", "aws_ebs_volume.v", "FAILED", "UTF-16 LE with BOM (PowerShell `terraform show -json > f`)", "utf-16"),
    ("e48", "POL-012", "aws_ebs_volume.v", "FAILED", "UTF-8 with BOM", "utf-8-sig"),
]


# =============================================================================
# BATCH B (held-out). Written 2026-09-22 AFTER the rule set was frozen
# (rules_sha256 7e0d08d7...fd8f0) and never used to change a rule. Derived from the
# same requirement texts; results are reported as-is, including known gaps.
# =============================================================================
def _mod_plan(root_res, mod_name, mod_res, call_exprs, mod_refs):
    p = plan(root_res)
    p["planned_values"]["root_module"]["child_modules"] = [{"address": f"module.{mod_name}", "resources": [
        {"address": f"module.{mod_name}.{t}.{n}", "mode": "managed", "type": t, "name": n, "values": v}
        for t, n, v in mod_res]}]
    p["configuration"]["root_module"]["module_calls"] = {mod_name: {
        "source": "./m", "expressions": {k: {"references": v} for k, v in call_exprs.items()},
        "module": {"resources": [{"address": f"{t}.{n}", "mode": "managed", "type": t, "name": n,
                                  "expressions": {k: {"references": r} for k, r in mod_refs.get(f"{t}.{n}", {}).items()}}
                                 for t, n, _ in mod_res], "variables": {k: {} for k in call_exprs}}}}
    return p


HELDOUT = [
    ("h01", "POL-008", "aws_security_group.sg", "FAILED", "Port range 3000-4000 (covers RDP) from ::/0",
     plan([SG([ING(3000, 4000, v6=["::/0"])])])),
    ("h02", "POL-008", "aws_security_group.sg", "PASSED", "SSH from 0.0.0.0/1 (not the literal any-address CIDR named by the control)",
     plan([SG([ING(22, 22, v4=["0.0.0.0/1"])])])),
    ("h03", "POL-008", "aws_vpc_security_group_ingress_rule.r", "FAILED", "All-protocol v5 ingress rule from ::/0",
     plan([SG([]), ("aws_vpc_security_group_ingress_rule", "r", {"ip_protocol": "-1", "cidr_ipv6": "::/0"})])),
    ("h04", "POL-009", "aws_security_group_rule.r", "FAILED", "Standalone rule tcp 0-65535 from ::/0",
     plan([SG([]), ("aws_security_group_rule", "r", {"type": "ingress", "from_port": 0, "to_port": 65535,
                                                     "protocol": "tcp", "ipv6_cidr_blocks": ["::/0"]})])),
    ("h05", "POL-009", "aws_security_group.sg", "PASSED", "udp 53 from 0.0.0.0/0",
     plan([SG([ING(53, 53, proto="udp", v4=["0.0.0.0/0"])])])),
    ("h06", "POL-004", "aws_iam_policy.p", "FAILED", "'*' mixed into action and resource lists",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": ["s3:GetObject", "*"],
                                                         "Resource": ["arn:aws:s3:::x/*", "*"]})})])),
    ("h07", "POL-004", "aws_iam_policy.p", "FAILED", "Policy document is not valid JSON (cannot be verified)",
     plan([("aws_iam_policy", "p", {"policy": "{not json"})])),
    ("h08", "POL-011", "aws_iam_policy.p", "FAILED", "iam:Attach* on *",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "iam:Attach*", "Resource": "*"})})])),
    ("h09", "POL-011", "aws_iam_policy.p", "FAILED", "sts:AssumeRole on *",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"})})])),
    ("h10", "POL-011", "aws_iam_policy.p", "PASSED", "iam:Get* on * (read-only)",
     plan([("aws_iam_policy", "p", {"policy": pol_list({"Effect": "Allow", "Action": "iam:Get*", "Resource": "*"})})])),
    ("h11", "POL-011", "aws_iam_user_policy.p", "FAILED", "iam:PutRolePolicy with '*' inside a resource list",
     plan([("aws_iam_user_policy", "p", {"user": "u", "policy": pol_list({"Effect": "Allow", "Action": ["iam:PutRolePolicy"],
                                                                         "Resource": ["arn:aws:iam::1:role/a", "*"]})})])),
    ("h12", "POL-002", "aws_s3_bucket.b", "PASSED", "Private inline ACL and complete PAB (literal bucket)",
     plan([("aws_s3_bucket", "b", {"bucket": "edge-bucket", "acl": "private"}),
           ("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB, bucket="edge-bucket"))])),
    ("h13", "POL-002", "aws_s3_bucket.b", "FAILED", "public-read-write via aws_s3_bucket_acl despite complete PAB",
     plan([BUCKET, ("aws_s3_bucket_acl", "a", {"acl": "public-read-write"}),
           ("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB))],
          {"aws_s3_bucket_acl.a": {"bucket": REF_B}, "aws_s3_bucket_public_access_block.pab": {"bucket": REF_B}})),
    ("h14", "POL-001", "aws_s3_bucket.b", "FAILED", "SSE configuration resource with no algorithm",
     plan([BUCKET, ("aws_s3_bucket_server_side_encryption_configuration", "sse", {"rule": [{}]})],
          {"aws_s3_bucket_server_side_encryption_configuration.sse": {"bucket": REF_B}})),
    ("h15", "POL-006", "aws_s3_bucket.b", "FAILED", "Inline versioning block with enabled=false",
     plan([("aws_s3_bucket", "b", {"bucket": "edge-bucket", "versioning": [{"enabled": False}]})])),
    ("h16", "POL-007", "aws_s3_bucket.b", "PASSED", "Inline logging with literal target bucket",
     plan([("aws_s3_bucket", "b", {"bucket": "edge-bucket", "logging": [{"target_bucket": "logs"}]})])),
    ("h17", "POL-015", "aws_s3_bucket.b", "PASSED", "SecureTransport value 'False' (capitalised string)",
     plan([BUCKET, ("aws_s3_bucket_policy", "p", {"bucket": "edge-bucket", "policy": pol_list(dict(
         TLS_DENY, Condition={"Bool": {"aws:SecureTransport": "False"}}))})])),
    ("h18", "POL-015", "aws_s3_bucket.b", "PASSED", "TLS deny with Statement as a single object",
     plan([BUCKET, ("aws_s3_bucket_policy", "p", {"bucket": "edge-bucket", "policy": pol(TLS_DENY)})])),
    ("h19", "POL-012", "module.data.aws_ebs_volume.v", "PASSED", "Encrypted EBS in a child module",
     plan([], child=("data", [("aws_ebs_volume", "v", {"size": 10, "encrypted": True})]))),
    ("h20", "POL-013", "aws_db_instance.d", "PASSED", "storage_encrypted=true",
     plan([("aws_db_instance", "d", {"engine": "mysql", "storage_encrypted": True})])),
    ("h21", "POL-005", "plan", "FAILED", "Single-region trail only",
     plan([("aws_cloudtrail", "t", {"name": "t", "is_multi_region_trail": False, "enable_log_file_validation": True})])),
    ("h22", "POL-014", "plan", "PASSED", "Single trail with validation enabled",
     plan([("aws_cloudtrail", "t", {"name": "t", "is_multi_region_trail": True, "enable_log_file_validation": True})])),
    ("h23", "POL-002", "aws_s3_bucket.b", "PASSED", "Complete PAB in a child module; bucket passed as module input variable",
     _mod_plan([BUCKET], "guard", [("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB))],
               {"bucket_id": REF_B}, {"aws_s3_bucket_public_access_block.pab": {"bucket": ["var.bucket_id"]}})),
    ("h24", "POL-002", "aws_s3_bucket.b", "PASSED", "Complete PAB in a child module; bucket reached through a local value",
     _mod_plan([BUCKET], "guard", [("aws_s3_bucket_public_access_block", "pab", dict(FULL_PAB))],
               {"bucket_id": REF_B}, {"aws_s3_bucket_public_access_block.pab": {"bucket": ["local.target"]}})),
]


def main() -> None:
    manifest = []
    for cid, pid, res, exp, desc, p in CASES:
        (OUT / f"{cid}.json").write_text(json.dumps(p, indent=2), encoding="utf-8")
        manifest.append({"id": cid, "batch": "A-development", "file": f"{cid}.json", "policy_id": pid,
                         "resource": res, "expected": exp, "description": desc})
    for cid, pid, res, exp, desc, p in HELDOUT:
        (OUT / f"{cid}.json").write_text(json.dumps(p, indent=2), encoding="utf-8")
        manifest.append({"id": cid, "batch": "B-heldout", "file": f"{cid}.json", "policy_id": pid,
                         "resource": res, "expected": exp, "description": desc})
    base = plan([("aws_ebs_volume", "v", {"size": 10})])
    for cid, pid, res, exp, desc, enc in ENCODING_CASES:
        (OUT / f"{cid}.json").write_bytes(json.dumps(base, indent=2).encode(enc))
        manifest.append({"id": cid, "batch": "A-development", "file": f"{cid}.json", "policy_id": pid,
                         "resource": res, "expected": exp, "description": desc})
    (OUT / "edge_manifest.json").write_text(json.dumps({"cases": manifest}, indent=2), encoding="utf-8")
    print(f"wrote {len(manifest)} edge cases to {OUT}")


if __name__ == "__main__":
    main()
