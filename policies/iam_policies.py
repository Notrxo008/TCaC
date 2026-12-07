"""Policy-as-Code rules for IAM least-privilege enforcement.

Design notes: rules also apply to inline role/user/group policies; POL-011 uses
IAM wildcard semantics (case-insensitive, `*`/`?` globbing), so `iam:*`,
`iam:Pass*` and `*` are recognised as granting escalation actions; POL-010 is
reported per access-key resource instead of once per plan.
"""
from __future__ import annotations

import fnmatch
import json
from typing import Any, Dict, List, Tuple

CheckResult = List[Tuple[bool, str, Dict[str, Any]]]

IAM_POLICY_TYPES = ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"]

ESCALATION_ACTIONS = {
    "iam:passrole", "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:attachrolepolicy", "iam:attachuserpolicy", "iam:attachgrouppolicy",
    "iam:putrolepolicy", "iam:putuserpolicy", "iam:putgrouppolicy",
    "iam:createaccesskey", "iam:updateassumerolepolicy", "sts:assumerole",
}


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _load_doc(resource: Dict[str, Any]) -> Any:
    raw = (resource.get("values") or {}).get("policy")
    if not raw:
        return None
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None
    return raw


def _no_doc(resource: Dict[str, Any]) -> CheckResult:
    if (resource.get("values") or {}).get("policy"):
        return [(False, "Policy document is not valid JSON.", {})]
    return [(True, "No inline policy document found.", {"policy": None})]


# ---------------------------------------------------------------------- POL-004
def check_wildcard_admin(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-004 — Deny IAM policy documents with Action='*' on Resource='*'."""
    doc = _load_doc(resource)
    if doc is None:
        return _no_doc(resource)
    statements = _as_list(doc.get("Statement"))
    violations = []
    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if ("*" in actions or "*:*" in actions) and "*" in resources:
            violations.append({"statement_index": idx, "sid": stmt.get("Sid"),
                               "actions": actions, "resources": resources})
    if violations:
        return [(False, "IAM policy grants wildcard administrator access (Action='*' on Resource='*').",
                 {"violations": violations})]
    return [(True, "IAM policy does not grant wildcard admin access.",
             {"statements_checked": len(statements)})]


# ---------------------------------------------------------------------- POL-010
def check_no_static_access_keys(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-010 — Long-lived static access keys must not be provisioned (one finding per key)."""
    return [(False, "Long-lived IAM access key is provisioned in code. Use roles or SSO instead.",
             {"user": (resource.get("values") or {}).get("user")})]


# ---------------------------------------------------------------------- POL-011
def _grants(pattern: str) -> List[str]:
    p = pattern.lower()
    return sorted(a for a in ESCALATION_ACTIONS if fnmatch.fnmatchcase(a, p))


def check_privilege_escalation(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-011 — IAM policy must not grant privilege-escalation actions with wildcard resources."""
    doc = _load_doc(resource)
    if doc is None:
        return _no_doc(resource)
    statements = _as_list(doc.get("Statement"))
    flagged = []
    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
            continue
        if "*" not in _as_list(stmt.get("Resource")):
            continue
        hits = sorted({a for pat in _as_list(stmt.get("Action")) if isinstance(pat, str) for a in _grants(pat)})
        if hits:
            flagged.append({"statement_index": idx, "sid": stmt.get("Sid"),
                            "action_patterns": _as_list(stmt.get("Action")), "escalation_actions": hits})
    if flagged:
        return [(False, "IAM policy allows privilege-escalation actions on Resource='*'.",
                 {"violations": flagged})]
    return [(True, "No privilege-escalation primitives granted with wildcard resources.",
             {"statements_checked": len(statements)})]
