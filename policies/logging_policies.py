"""Policy-as-Code rules covering CloudTrail audit logging."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

CheckResult = List[Tuple[bool, str, Dict[str, Any]]]


def _trails(ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [r for r in ctx.get("resources", []) if r.get("type") == "aws_cloudtrail"]


# ---------------------------------------------------------------------- POL-005
def check_audit_logging_enabled(
    _resource: Dict[str, Any], ctx: Dict[str, Any]
) -> CheckResult:
    """POL-005 — At least one enabled, multi-region CloudTrail must exist."""
    trails = _trails(ctx)
    if not trails:
        return [(False,
                 "No aws_cloudtrail resource is defined in the plan.",
                 {"cloudtrail_count": 0})]

    enabled_trails = []
    for t in trails:
        vals = t.get("values", {}) or {}
        if vals.get("enable_logging", True) and vals.get(
            "is_multi_region_trail", False
        ):
            enabled_trails.append(t.get("address"))

    if enabled_trails:
        return [(True,
                 f"Found enabled multi-region CloudTrail(s): {enabled_trails}.",
                 {"cloudtrail_count": len(trails),
                  "enabled_multi_region_trails": enabled_trails})]

    return [(False,
             "CloudTrail exists but is disabled or not multi-region.",
             {"cloudtrail_count": len(trails),
              "trails": [t.get("address") for t in trails]})]


# ---------------------------------------------------------------------- POL-014
def check_log_file_validation(
    _resource: Dict[str, Any], ctx: Dict[str, Any]
) -> CheckResult:
    """POL-014 — CloudTrails must enable log-file validation (tamper-evidence)."""
    trails = _trails(ctx)
    if not trails:
        # POL-005 already fails on this; the validation control has nothing to evaluate.
        return [("NOT_APPLICABLE", "No CloudTrail present (POL-005 covers this).",
                 {"cloudtrail_count": 0})]

    bad = [
        t.get("address") for t in trails
        if not (t.get("values") or {}).get("enable_log_file_validation", False)
    ]
    if bad:
        return [(False,
                 f"CloudTrail(s) without enable_log_file_validation=true: {bad}.",
                 {"failing_trails": bad})]
    return [(True, "All CloudTrails have log-file validation enabled.",
             {"trail_count": len(trails)})]
