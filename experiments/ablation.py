"""E10 — Ablation study.

Each variant disables exactly one TCaC mechanism (by patching the engine at run
time; the source files are not modified) and re-runs the same measurements:

  * detection   : F1 on the real third-party plans (C3, all units and held-out
                  batch B) and correct verdicts on the 72 edge cases (C2);
  * traceability: link completeness of the requirement catalogue (8 checks x 15
                  requirements, as in E4);
  * evidence    : fraction of findings on the authored corpus (C1) whose record
                  is complete, i.e. carries the 11 traceability fields, typed and
                  strength-graded sources, and a report bound to its inputs by
                  verifiable SHA-256 digests (13 items); plus whether a one-bit
                  tampering of a stored report is detected.

    python experiments/ablation.py   ->  results/e10_ablation.json
"""
from __future__ import annotations

import contextlib
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import run_experiments as X                     # noqa: E402
from policies import iam_policies, network_policies, plan_model, policy_engine  # noqa: E402
from policies.plan_model import PlanModel, _ref_to_resource  # noqa: E402

PE = policy_engine.PolicyEngine
ORIG = {
    "references": PlanModel.references,
    "_resolve": PlanModel._resolve,
    "siblings_of": PlanModel.siblings_of,
    "registry": PE.POLICY_REGISTRY,
    "grants": iam_policies._grants,
    "covers": network_policies._covers,
    "load_plan": policy_engine.load_plan,
    "build_report": PE._build_report,
    "load_requirements": X.load_requirements,
    "verdict": PE._verdict,
}


# ---------------------------------------------------------------- patches
def _no_references(self, resource, attr):
    return set()


def _resolve_no_vars(self, refs, prefix, depth=0):
    return {prefix + t for t in (_ref_to_resource(r) for r in refs or []) if t}


def _siblings_no_modern(self, target, sib_type, attr="bucket"):
    if sib_type in ("aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_acl"):
        return []
    return ORIG["siblings_of"](self, target, sib_type, attr)


def _registry_no_coverage():
    reg = copy.deepcopy({k: dict(v) for k, v in ORIG["registry"].items()})
    for pid in ("POL-004", "POL-011"):
        reg[pid]["resource_types"] = ["aws_iam_policy"]
    for pid in ("POL-008", "POL-009"):
        reg[pid]["resource_types"] = ["aws_security_group"]
    return reg


def _grants_exact(pattern):
    p = pattern.lower()
    return [p] if p in iam_policies.ESCALATION_ACTIONS else []


def _covers_ports_only(rule, port):
    try:
        return int(rule["from_port"]) <= port <= int(rule["to_port"])
    except (TypeError, ValueError):
        return False


def _load_utf8_only(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _report_without_binding(self, findings, plan):
    rep = ORIG["build_report"](self, findings, plan)
    rep.pop("provenance", None)
    return rep


def _verdict_forced(outcome):
    """No INDETERMINATE: an undecidable unit is forced to FAILED (forced decision)."""
    v = ORIG["verdict"](outcome)
    return policy_engine.FAILED if v == policy_engine.INDETERMINATE else v


def _requirements_ungraded(engine_name="v2"):
    cat = ORIG["load_requirements"](engine_name)
    for r in cat["requirements"].values():
        for s in r.get("sources", []):
            s.pop("mapping", None)
    return cat


VARIANTS = [
    ("full", "Full TCaC", {}),
    ("no_refs", "− reference resolution", {"references": _no_references}),
    ("no_module_inputs", "− module-input resolution", {"_resolve": _resolve_no_vars}),
    ("no_coverage", "− extended resource coverage", {"registry": "no_coverage", "siblings_of": _siblings_no_modern}),
    ("no_wildcards", "− wildcard / all-protocol semantics", {"grants": _grants_exact, "covers": _covers_ports_only}),
    ("no_loader", "− robust plan loader (UTF-8 only)", {"load_plan": _load_utf8_only}),
    ("no_grading", "− graded mapping strength", {"load_requirements": _requirements_ungraded}),
    ("no_binding", "− evidence binding (no digests)", {"build_report": _report_without_binding}),
    ("no_indeterminate", "− INDETERMINATE verdict (undecidable -> FAILED)", {"verdict": _verdict_forced}),
]


@contextlib.contextmanager
def patched(p):
    try:
        if "references" in p:
            PlanModel.references = p["references"]
        if "_resolve" in p:
            PlanModel._resolve = p["_resolve"]
        if "siblings_of" in p:
            PlanModel.siblings_of = p["siblings_of"]
        if p.get("registry") == "no_coverage":
            PE.POLICY_REGISTRY = _registry_no_coverage()
        if "grants" in p:
            iam_policies._grants = p["grants"]
        if "covers" in p:
            network_policies._covers = p["covers"]
        if "load_plan" in p:
            policy_engine.load_plan = p["load_plan"]
        if "build_report" in p:
            PE._build_report = p["build_report"]
        if "load_requirements" in p:
            X.load_requirements = p["load_requirements"]
        if "verdict" in p:
            PE._verdict = staticmethod(p["verdict"])
        yield
    finally:
        PlanModel.references = ORIG["references"]
        PlanModel._resolve = ORIG["_resolve"]
        PlanModel.siblings_of = ORIG["siblings_of"]
        PE.POLICY_REGISTRY = ORIG["registry"]
        iam_policies._grants = ORIG["grants"]
        network_policies._covers = ORIG["covers"]
        policy_engine.load_plan = ORIG["load_plan"]
        PE._build_report = ORIG["build_report"]
        X.load_requirements = ORIG["load_requirements"]
        PE._verdict = staticmethod(ORIG["verdict"])


# ---------------------------------------------------------------- measurements
def link_completeness(e1r, e2r):
    """E4 with the catalogue as seen by the current variant."""
    orig = X.load_requirements
    r = X.e4("v2", e1r, e2r)
    X.load_requirements = orig
    return r["link_checks_passed"], r["link_checks_total"]


def evidence_completeness():
    eng = X.make_engine("v2")
    manifest = json.loads((X.SCEN / "manifest.json").read_text(encoding="utf-8"))["scenarios"]
    total = complete = 0
    for s in manifest:
        ev = eng.evaluate(X.load_plan_with("v2", X.SCEN / s["file"]))
        prov = ev.get("provenance") or {}
        bound = all(prov.get(k) for k in ("plan_sha256", "requirements_sha256", "rules_sha256")) \
            and policy_engine.verify_report(ev)
        for f in ev["results"]:
            total += 1
            fields_ok = all(f.get(k) not in (None, "") for k in X.FINDING_FIELDS) and isinstance(f.get("evidence"), dict)
            graded = bool(f.get("sources")) and all(
                src.get("type") in X.SOURCE_TYPES and src.get("mapping") in X.MAPPING_GRADES for src in f["sources"])
            complete += fields_ok and graded and bound
    # tamper test on one stored report
    ev = eng.evaluate(X.load_plan_with("v2", X.SCEN / "01_baseline_all_broken.json"))
    tampered = copy.deepcopy(ev)
    tampered["results"][0]["result"] = "PASSED"
    detected = bool(ev.get("provenance")) and policy_engine.verify_report(ev) and not policy_engine.verify_report(tampered)
    return complete, total, detected


def run_variant(key, label, p):
    with patched(p):
        e1 = X.e1("v2")
        e2 = X.e2("v2")
        e3 = X.e3("v2")
        links = link_completeness(e1, e2)
        evc, evt, tamper = evidence_completeness()
    c1 = e1["formats"]["canonical"]["confusion"]
    return {
        "key": key, "label": label,
        "c1_canonical": {k: c1[k] for k in ("tp", "fp", "fn", "tn", "f1")},
        "c2_correct": e2["correct"], "c2_cases": e2["cases"], "c2_crashes": e2["crashes"],
        "c2_heldout_correct": e2["by_batch"]["B-heldout"]["correct"],
        "c2_abstained": e2["abstained"], "c2_wrong": e2["wrong"],
        "c3_all": {k: e3["confusion"][k] for k in ("tp", "fp", "fn", "tn", "n", "abstained", "coverage",
                                                   "precision", "recall", "f1", "specificity", "balanced_accuracy")},
        "c3_all_indet_as_fail": {k: e3["confusion_indet_as_fail"][k] for k in ("tp", "fp", "fn", "tn", "precision", "recall", "f1")},
        "c3_heldout": {k: e3["by_batch"]["B-heldout"]["confusion"][k]
                       for k in ("tp", "fp", "fn", "tn", "n", "abstained", "precision", "recall", "f1")},
        "c3_crash_units": e3["crash_units"],
        "link_passed": links[0], "link_total": links[1],
        "evidence_complete": evc, "evidence_total": evt, "tamper_detected": tamper,
    }


def main():
    rows = [run_variant(*v) for v in VARIANTS]
    out = {"description": __doc__, "variants": rows}
    (X.RES / "e10_ablation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    for r in rows:
        print(f"{r['label']:<38} C3 F1 {r['c3_all']['f1']:.3f} (P {r['c3_all']['precision']:.3f} R {r['c3_all']['recall']:.3f}) "
              f"abst {r['c3_all']['abstained']} FP {r['c3_all']['fp']} FN {r['c3_all']['fn']} | asFail F1 {r['c3_all_indet_as_fail']['f1']:.3f} "
              f"held-out F1 {r['c3_heldout']['f1']:.3f} abst {r['c3_heldout']['abstained']}  C2 {r['c2_correct']}/{r['c2_cases']} "
              f"(abst {r['c2_abstained']}, wrong {r['c2_wrong']})  "
              f"links {r['link_passed']}/{r['link_total']}  evidence {r['evidence_complete']}/{r['evidence_total']} "
              f"tamper {r['tamper_detected']}  C1 {r['c1_canonical']}")


if __name__ == "__main__":
    main()
