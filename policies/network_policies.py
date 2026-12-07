"""Policy-as-Code rules for network security groups.

Design notes: rules are normalised from three Terraform encodings — inline
`ingress` blocks on aws_security_group, standalone aws_security_group_rule
(type = ingress) and aws_vpc_security_group_ingress_rule (AWS provider v5) —
and an all-protocol rule (protocol "-1", which Terraform encodes with ports 0-0)
is treated as covering every port.
"""
from __future__ import annotations

from typing import Any, Dict, List, Tuple

CheckResult = List[Tuple[bool, str, Dict[str, Any]]]

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
SG_TYPES = ["aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"]
ALL_PROTOCOLS = {"-1", "all"}


def _cidrs(*vals: Any) -> List[str]:
    out: List[str] = []
    for v in vals:
        if isinstance(v, list):
            out.extend(x for x in v if isinstance(x, str))
        elif isinstance(v, str):
            out.append(v)
    return out


def ingress_rules(resource: Dict[str, Any]) -> List[Dict[str, Any]]:
    v = resource.get("values", {}) or {}
    t = resource.get("type")
    if t == "aws_security_group":
        rules = v.get("ingress") or []
        rules = [rules] if isinstance(rules, dict) else rules
        return [{"from_port": r.get("from_port"), "to_port": r.get("to_port"),
                 "protocol": str(r.get("protocol", "")).lower(),
                 "cidrs": _cidrs(r.get("cidr_blocks"), r.get("ipv6_cidr_blocks"))}
                for r in rules if isinstance(r, dict)]
    if t == "aws_security_group_rule":
        if v.get("type") != "ingress":
            return []
        return [{"from_port": v.get("from_port"), "to_port": v.get("to_port"),
                 "protocol": str(v.get("protocol", "")).lower(),
                 "cidrs": _cidrs(v.get("cidr_blocks"), v.get("ipv6_cidr_blocks"))}]
    if t == "aws_vpc_security_group_ingress_rule":
        return [{"from_port": v.get("from_port"), "to_port": v.get("to_port"),
                 "protocol": str(v.get("ip_protocol", "")).lower(),
                 "cidrs": _cidrs(v.get("cidr_ipv4"), v.get("cidr_ipv6"))}]
    return []


def _covers(rule: Dict[str, Any], port: int) -> bool:
    if rule["protocol"] in ALL_PROTOCOLS:
        return True
    try:
        return int(rule["from_port"]) <= port <= int(rule["to_port"])
    except (TypeError, ValueError):
        return False


# ---------------------------------------------------------------------- POL-008
def check_no_public_admin_ports(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-008 — no SSH/RDP ingress from the public internet."""
    rules = ingress_rules(resource)
    violations = []
    for idx, rule in enumerate(rules):
        public = [c for c in rule["cidrs"] if c in PUBLIC_CIDRS]
        if not public:
            continue
        for port, label in ADMIN_PORTS.items():
            if _covers(rule, port):
                violations.append({"rule_index": idx, "port": port, "service": label,
                                   "from_port": rule["from_port"], "to_port": rule["to_port"],
                                   "protocol": rule["protocol"], "cidrs": public})
    if violations:
        return [(False, "Admin port(s) exposed to the public internet: "
                        f"{sorted({v['service'] for v in violations})}.", {"violations": violations})]
    return [(True, "No admin ports (SSH/RDP) exposed to 0.0.0.0/0 or ::/0.", {"rules_checked": len(rules)})]


# ---------------------------------------------------------------------- POL-009
def check_no_wide_open_ingress(resource: Dict[str, Any], _ctx: Dict[str, Any]) -> CheckResult:
    """POL-009 — no public ingress on all protocols or the full port range."""
    rules = ingress_rules(resource)
    violations = []
    for idx, rule in enumerate(rules):
        if not any(c in PUBLIC_CIDRS for c in rule["cidrs"]):
            continue
        wide_ports = False
        try:
            wide_ports = int(rule["from_port"]) <= 0 and int(rule["to_port"]) >= 65535
        except (TypeError, ValueError):
            pass
        if rule["protocol"] in ALL_PROTOCOLS or rule["protocol"] == "" or wide_ports:
            violations.append({"rule_index": idx, **rule})
    if violations:
        return [(False, "Wide-open ingress (all ports or all protocols) from the public internet.",
                 {"violations": violations})]
    return [(True, "No wide-open public ingress.", {"rules_checked": len(rules)})]
