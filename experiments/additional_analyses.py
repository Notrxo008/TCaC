"""Additional analyses: catalogue scaling, CI gate decisions and count reconciliation.

  E11  catalogue scaling   : scan time, findings and report size as the requirement catalogue grows
                             from 15 to 15,000 requirements (synthetic copies mapped N:1 onto the
                             15 rules), on a 100-resource replicated plan and on the 55-resource real plan.
  E12  CI gate decisions   : per real plan (C3), the gate decision with and without the
                             INDETERMINATE verdict, against the labelled ground truth.
  E13  count reconciliation: how the 330 decisions, 437 findings, 145/144 and 114/113 units arise.

    python experiments/additional_analyses.py  ->  results/e11_catalogue_scaling.json,
                                                 results/e12_gate.json, results/e13_counts.json
"""
from __future__ import annotations

import copy
import json
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import run_experiments as X                       # noqa: E402
from policies import policy_engine as PEm          # noqa: E402
from policies.policy_engine import PolicyEngine    # noqa: E402


def replicated_catalogue(base, n_total):
    cat = copy.deepcopy(base)
    reqs = cat["requirements"]
    items = list(base["requirements"].items())
    i = 0
    while len(reqs) < n_total:
        rid, r = items[i % len(items)]
        reqs[f"{rid}-COPY{i // len(items) + 1:05d}"] = copy.deepcopy(r)
        i += 1
    return cat


def time_eval(eng, plan, reps):
    eng.evaluate(plan)
    ts = []
    for _ in range(reps):
        t0 = time.perf_counter()
        ev = eng.evaluate(plan)
        ts.append(time.perf_counter() - t0)
    return statistics.median(ts), ev


def e11():
    base = X.load_requirements()
    plans = {"scaled_100": X.scaled_plan(10), "real_55": X.load_plan_with("v2", X.EXT / "plan__tfplan.json")}
    rows = []
    for n in (15, 150, 1500, 15000):
        cat = replicated_catalogue(base, n)
        t0 = time.perf_counter()
        eng = PolicyEngine(cat)
        init_s = time.perf_counter() - t0
        for pname, plan in plans.items():
            reps = 10 if n <= 1500 else 3
            med, ev = time_eval(eng, plan, reps)
            rows.append({"requirements": n, "plan": pname,
                         "resources": len(X.policy_engine_model(plan)) if hasattr(X, "policy_engine_model") else None,
                         "engine_init_s": init_s, "median_scan_s": med, "reps": reps,
                         "findings": len(ev["results"]),
                         "report_bytes": len(json.dumps(ev).encode("utf-8"))})
            print(rows[-1]["requirements"], pname, round(med, 4), rows[-1]["findings"], flush=True)
            del ev
    # resource counts
    from policies.plan_model import PlanModel
    for r in rows:
        r["resources"] = len(PlanModel(plans[r["plan"]]).resources)
    return {"note": "Synthetic catalogue growth: requirement copies mapped N:1 onto the same 15 rules. "
                    "Rules are code; adding rules is not measured here.", "rows": rows}


def e12():
    eng = X.make_engine("v2")
    labels = json.loads((X.EXT / "labels.json").read_text(encoding="utf-8"))["labels"]
    truth = defaultdict(set)
    for lab in labels:
        truth[lab["file"]].add(lab["expected"])
    rows = []
    for f in sorted(truth):
        ev = eng.evaluate(X.load_plan_with("v2", X.EXT / f))
        new = PEm.EXIT_CODES[ev["overall_result"]]
        forced = 1 if ev["overall_result"] in ("FAILED", "INDETERMINATE") else 0
        rows.append({"file": f, "labelled_has_violation": "FAILED" in truth[f],
                     "overall_result": ev["overall_result"], "exit_review_mode": new,
                     "exit_forced_decision": forced,
                     "indeterminate_findings": ev["summary"]["indeterminate"],
                     "failed_findings": ev["summary"]["failed"]})
    changed = [r for r in rows if (r["exit_review_mode"] != 0) != (r["exit_forced_decision"] != 0)
               or r["exit_review_mode"] == 2]
    demo = eng.evaluate(X.load_plan_with("v2", ROOT / "examples" / "constructed" / "compliant_except_local_pab_link.json"))
    return {"constructed_example": {"overall_result": demo["overall_result"], "summary": demo["summary"],
                                    "exit_review_mode": PEm.EXIT_CODES[demo["overall_result"]]},
            "plans": len(rows), "plans_with_labelled_violation": sum(r["labelled_has_violation"] for r in rows),
            "blocked_forced": sum(r["exit_forced_decision"] == 1 for r in rows),
            "exit1_review": sum(r["exit_review_mode"] == 1 for r in rows),
            "exit2_review": sum(r["exit_review_mode"] == 2 for r in rows),
            "decision_changed": [r["file"] for r in changed], "rows": rows}


def e13():
    eng = X.make_engine("v2")
    manifest = json.loads((X.SCEN / "manifest.json").read_text(encoding="utf-8"))["scenarios"]
    by_verdict, by_scope, per_rule = Counter(), Counter(), Counter()
    for s in manifest:
        ev = eng.evaluate(X.load_plan_with("v2", X.SCEN / s["file"]))
        for f in ev["results"]:
            by_verdict[f["result"]] += 1
            scope = "plan-scoped" if f["resource"] == "plan" else ("no applicable resource" if f["resource"] == "n/a"
                                                                    else "resource-scoped")
            by_scope[scope] += 1
            per_rule[f["policy_id"]] += 1
    labels = json.loads((X.EXT / "labels.json").read_text(encoding="utf-8"))["labels"]
    c3 = defaultdict(Counter)
    for lab in labels:
        c3[lab.get("batch")][lab["expected"]] += 1
    return {"c1_scenarios": len(manifest), "c1_rules": len(X.POLICIES),
            "c1_decisions": len(manifest) * len(X.POLICIES),
            "c1_findings": sum(by_verdict.values()), "c1_findings_by_verdict": dict(by_verdict),
            "c1_findings_by_scope": dict(by_scope), "c1_findings_per_rule": dict(sorted(per_rule.items())),
            "c3_units_by_batch_and_label": {b: dict(v) for b, v in c3.items()}}


def main():
    out = {"e11_catalogue_scaling.json": e11(), "e12_gate.json": e12(), "e13_counts.json": e13()}
    for name, obj in out.items():
        (X.RES / name).write_text(json.dumps(obj, indent=2), encoding="utf-8")
    for r in out["e11_catalogue_scaling.json"]["rows"]:
        print(r)
    g = out["e12_gate.json"]
    print({k: v for k, v in g.items() if k != "rows"})
    print(json.dumps(out["e13_counts.json"], indent=1))


if __name__ == "__main__":
    main()
