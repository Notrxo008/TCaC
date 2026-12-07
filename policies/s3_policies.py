"""Policy-as-Code rules covering S3 storage, tags, versioning, logging, TLS.

Design notes:
  * sibling resources are linked to their bucket through resolved configuration
    references, not only through a literal bucket name (required on
    real plans where `bucket = aws_s3_bucket.x.id` is unknown at plan time);
  * POL-001 accepts aws_s3_bucket_server_side_encryption_configuration
    (AWS provider >= v4), which its own remediation text recommends;
  * POL-002 inspects aws_s3_bucket_acl;
  * POL-007 accepts an inline logging block whose target is unknown at plan time;
  * POL-015 accepts a JSON-boolean `false` condition value.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

CheckResult = List[Tuple[Any, str, Dict[str, Any]]]   # outcome: True | False | "INDETERMINATE"
INDETERMINATE = "INDETERMINATE"
PUBLIC_ACLS = {"public-read", "public-read-write"}


def _values(resource: Dict[str, Any]) -> Dict[str, Any]:
    return resource.get("values", {}) or {}


def _first(x: Any) -> Any:
    return x[0] if isinstance(x, list) and x else x


def _sse_algorithm(rules: Any) -> Any:
    for rule in rules if isinstance(rules, list) else [rules]:
        if not isinstance(rule, dict):
            continue
        block = _first(rule.get("apply_server_side_encryption_by_default"))
        if isinstance(block, dict) and block.get("sse_algorithm"):
            return block["sse_algorithm"]
    return None


def _fail_or_indeterminate(ctx: Dict[str, Any], sib_type: str, would_pass, reason: str,
                           evidence: Dict[str, Any]) -> CheckResult:
    """Return FAILED unless the plan holds an attachment of `sib_type` whose bucket link cannot be
    resolved and which would make the bucket pass if it belonged to it; then INDETERMINATE."""
    cands = [s["address"] for s in ctx["model"].unresolved(sib_type) if would_pass(s)]
    if cands:
        return [(INDETERMINATE,
                 f"{reason[:-1]} via a resolvable link, but {sib_type} {cands} has a bucket reference "
                 f"that the plan cannot resolve (e.g. a module local value); manual review required.",
                 dict(evidence, unresolved_candidates=cands))]
    return [(False, reason, evidence)]


# ---------------------------------------------------------------------- POL-001
def check_encryption(resource: Dict[str, Any], ctx: Dict[str, Any]) -> CheckResult:
    """POL-001 — S3 buckets must declare server-side encryption."""
    inline = _first(_values(resource).get("server_side_encryption_configuration"))
    if isinstance(inline, dict):
        alg = _sse_algorithm(inline.get("rule", []))
        if alg:
            return [(True, f"S3 bucket declares server-side encryption inline ({alg}).",
                     {"encryption_enabled": True, "algorithm": alg, "declared_by": resource.get("address")})]
    for s in ctx["model"].siblings_of(resource, "aws_s3_bucket_server_side_encryption_configuration"):
        alg = _sse_algorithm(_values(s).get("rule", []))
        if alg:
            return [(True, f"S3 bucket encrypted via {s['address']} ({alg}).",
                     {"encryption_enabled": True, "algorithm": alg, "declared_by": s["address"]})]
    return _fail_or_indeterminate(ctx, "aws_s3_bucket_server_side_encryption_configuration",
                                  lambda s: bool(_sse_algorithm(_values(s).get("rule", []))),
                                  "S3 bucket encryption is not declared.", {"encryption_enabled": False})


# ---------------------------------------------------------------------- POL-002
def check_public_access(resource: Dict[str, Any], ctx: Dict[str, Any]) -> CheckResult:
    """POL-002 — S3 buckets must block public access."""
    model = ctx["model"]
    acl = _values(resource).get("acl")
    acl_sources = [resource.get("address")] if acl in PUBLIC_ACLS else []
    for a in model.siblings_of(resource, "aws_s3_bucket_acl"):
        if _values(a).get("acl") in PUBLIC_ACLS:
            acl = _values(a).get("acl")
            acl_sources.append(a["address"])
    if acl_sources:
        return [(False, f"S3 bucket has public ACL '{acl}'.",
                 {"acl": acl, "declared_by": acl_sources})]

    flags = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
    for pab in model.siblings_of(resource, "aws_s3_bucket_public_access_block"):
        v = _values(pab)
        ev = {k: v.get(k) for k in flags}
        if all(v.get(k) is True for k in flags):
            return [(True, "Public access fully blocked via public_access_block.",
                     {"public_access_block": ev, "declared_by": pab["address"]})]
        return [(False, "Public access block is attached but incomplete.",
                 {"public_access_block": ev, "declared_by": pab["address"]})]
    return _fail_or_indeterminate(ctx, "aws_s3_bucket_public_access_block",
                                  lambda s: all(_values(s).get(k) is True for k in flags),
                                  "S3 bucket does not have a complete public_access_block attached.",
                                  {"acl": acl, "public_access_block": None})


# ---------------------------------------------------------------------- POL-003
def check_required_tags(resource: Dict[str, Any], ctx: Dict[str, Any]) -> CheckResult:
    """POL-003 — Resources must carry all required governance tags."""
    required = ctx.get("required_tags", [])
    tags = _values(resource).get("tags") or {}
    if not isinstance(tags, dict):
        tags = {}
    missing = [t for t in required if t not in tags]
    if not missing:
        return [(True, "All required tags are present.", {"tags": tags, "required_tags": required})]
    return [(False, f"Missing required tags: {missing}.",
             {"tags": tags, "missing_tags": missing, "required_tags": required})]


# ---------------------------------------------------------------------- POL-006
def check_versioning(resource: Dict[str, Any], ctx: Dict[str, Any]) -> CheckResult:
    """POL-006 — S3 buckets must have versioning enabled."""
    inline = _first(_values(resource).get("versioning"))
    if isinstance(inline, dict) and inline.get("enabled"):
        return [(True, "S3 versioning enabled inline.", {"versioning": inline})]
    for r in ctx["model"].siblings_of(resource, "aws_s3_bucket_versioning"):
        cfg = _first(_values(r).get("versioning_configuration"))
        status = cfg.get("status") if isinstance(cfg, dict) else None
        if status == "Enabled":
            return [(True, f"S3 versioning enabled via {r['address']}.",
                     {"status": status, "declared_by": r["address"]})]
        return [(False, f"S3 versioning resource attached but status='{status}'.",
                 {"status": status, "declared_by": r["address"]})]
    return _fail_or_indeterminate(
        ctx, "aws_s3_bucket_versioning",
        lambda s: isinstance(_first(_values(s).get("versioning_configuration")), dict)
        and _first(_values(s).get("versioning_configuration")).get("status") == "Enabled",
        "S3 versioning is not enabled.", {"versioning": None})


# ---------------------------------------------------------------------- POL-007
def check_access_logging(resource: Dict[str, Any], ctx: Dict[str, Any]) -> CheckResult:
    """POL-007 — S3 buckets must have server-access logging enabled."""
    model = ctx["model"]
    inline = _first(_values(resource).get("logging"))
    if isinstance(inline, dict):
        unknown = _first(model.unknown(resource).get("logging")) or {}
        if inline.get("target_bucket") or (isinstance(unknown, dict) and unknown.get("target_bucket")):
            return [(True, "S3 access logging declared inline.",
                     {"target_bucket": inline.get("target_bucket") or "(unknown at plan time)"})]
    for r in model.siblings_of(resource, "aws_s3_bucket_logging"):
        return [(True, f"S3 access logging enabled via {r['address']}.",
                 {"target_bucket": _values(r).get("target_bucket"), "declared_by": r["address"]})]
    return _fail_or_indeterminate(ctx, "aws_s3_bucket_logging", lambda s: True,
                                  "S3 access logging is not enabled.", {"logging": None})


# ---------------------------------------------------------------------- POL-015
def _is_false(v: Any) -> bool:
    return v is False or str(v).lower() == "false"


def _tls_deny_sid(doc: Any):
    """Return (True, sid) if a policy document denies aws:SecureTransport=false."""
    statements = doc.get("Statement", []) if isinstance(doc, dict) else []
    if isinstance(statements, dict):
        statements = [statements]
    for s in statements:
        if not isinstance(s, dict) or s.get("Effect") != "Deny":
            continue
        cond = s.get("Condition", {}) or {}
        for op in ("Bool", "BoolIfExists"):
            block = cond.get(op, {}) or {}
            if "aws:SecureTransport" in block and _is_false(block["aws:SecureTransport"]):
                return True, s.get("Sid")
    return False, None


def _policy_doc(r: Dict[str, Any]):
    raw = _values(r).get("policy")
    if not raw:
        return None
    try:
        return json.loads(raw) if isinstance(raw, str) else raw
    except json.JSONDecodeError:
        return None


def check_tls_enforced(resource: Dict[str, Any], ctx: Dict[str, Any]) -> CheckResult:
    """POL-015 — Bucket policy must deny non-TLS requests."""
    model = ctx["model"]
    unknown_docs = []
    for r in model.siblings_of(resource, "aws_s3_bucket_policy"):
        doc = _policy_doc(r)
        if doc is None:
            if model.unknown(r).get("policy"):
                unknown_docs.append(r["address"])   # policy text computed at apply time
            continue
        ok, sid = _tls_deny_sid(doc)
        if ok:
            return [(True, "TLS enforcement statement present (Deny on SecureTransport=false).",
                     {"statement_sid": sid, "declared_by": r["address"]})]
    if unknown_docs:
        return [(INDETERMINATE, f"Bucket policy {unknown_docs} is unknown at plan time (e.g. rendered by a "
                 "data source); the plan alone cannot show whether it denies non-TLS requests.",
                 {"policy": None, "unknown_policy_resources": unknown_docs})]
    return _fail_or_indeterminate(ctx, "aws_s3_bucket_policy", lambda s: _tls_deny_sid(_policy_doc(s) or {})[0],
                                  "No bucket policy denies non-TLS requests (aws:SecureTransport=false).",
                                  {"policy": None})
