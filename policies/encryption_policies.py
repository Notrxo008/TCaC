"""Policy-as-Code rules for at-rest encryption on volumes and databases."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

CheckResult = List[Tuple[bool, str, Dict[str, Any]]]


# ---------------------------------------------------------------------- POL-012
def check_ebs_encrypted(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-012 — aws_ebs_volume must have encrypted=true."""
    vals = resource.get("values", {}) or {}
    encrypted = bool(vals.get("encrypted"))
    if encrypted:
        return [(True, "EBS volume is encrypted at rest.",
                 {"encrypted": True, "kms_key_id": vals.get("kms_key_id")})]
    return [(False, "EBS volume is not encrypted at rest.",
             {"encrypted": False})]


# ---------------------------------------------------------------------- POL-013
def check_rds_encrypted(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-013 — aws_db_instance must have storage_encrypted=true."""
    vals = resource.get("values", {}) or {}
    encrypted = bool(vals.get("storage_encrypted"))
    if encrypted:
        return [(True, "RDS storage is encrypted at rest.",
                 {"storage_encrypted": True, "kms_key_id": vals.get("kms_key_id")})]
    return [(False, "RDS storage is not encrypted at rest.",
             {"storage_encrypted": False})]
