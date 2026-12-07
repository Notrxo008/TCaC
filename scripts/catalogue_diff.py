"""Catalogue maintenance helper.

Compares two versions of the requirement catalogue and lists, per changed requirement,
what changed (clause, control, sources and their mapping strength, rule mapping, severity,
remediation) and which rules must therefore be re-reviewed. Because every evidence report
records requirements_sha256 and catalogue_version, reports produced under the old catalogue
can be identified mechanically and re-issued.

It also lists, for a given source reference (e.g. "CIS AWS Foundations Benchmark v5.0.0 2.1.4"),
every requirement that cites it, which is the reuse question raised when a regulation or
benchmark is revised.

    python scripts/catalogue_diff.py OLD.yaml NEW.yaml
    python scripts/catalogue_diff.py NEW.yaml --source "NIST SP 800-53 Rev.5 SC-28"
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import yaml

FIELDS = ["legal_or_policy_clause", "technical_control", "sources", "mapped_policy_id", "severity",
          "remediation", "domain"]


def _load(path: str) -> Dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _rules(r: Dict[str, Any]) -> List[str]:
    m = r.get("mapped_policy_id")
    return [m] if isinstance(m, str) else list(m or [])


def diff(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    o, n = old.get("requirements", {}), new.get("requirements", {})
    changed = {}
    for rid in sorted(set(o) & set(n)):
        delta = [f for f in FIELDS if o[rid].get(f) != n[rid].get(f)]
        if delta:
            changed[rid] = {"fields": delta, "rules_to_review": sorted(set(_rules(o[rid])) | set(_rules(n[rid])))}
    return {"old_version": old.get("catalogue_version"), "new_version": new.get("catalogue_version"),
            "added": sorted(set(n) - set(o)), "removed": sorted(set(o) - set(n)), "changed": changed,
            "rules_to_review": sorted({p for c in changed.values() for p in c["rules_to_review"]}
                                      | {p for rid in set(n) - set(o) for p in _rules(n[rid])})}


def citing(cat: Dict[str, Any], source_ref: str) -> List[Dict[str, Any]]:
    out = []
    for rid, r in cat.get("requirements", {}).items():
        for s in r.get("sources", []):
            if source_ref.lower() in str(s.get("ref", "")).lower():
                out.append({"requirement": rid, "rules": _rules(r), "type": s.get("type"),
                            "mapping": s.get("mapping"), "ref": s.get("ref")})
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("catalogue")
    ap.add_argument("new", nargs="?")
    ap.add_argument("--source", default=None)
    a = ap.parse_args(argv)
    if a.source:
        print(json.dumps(citing(_load(a.catalogue), a.source), indent=2))
        return 0
    if not a.new:
        ap.error("give OLD and NEW catalogues, or --source")
    print(json.dumps(diff(_load(a.catalogue), _load(a.new)), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
