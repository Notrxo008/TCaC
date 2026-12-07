"""Complete experimental pipeline for the TCaC paper (E1-E9).

Usage:
    python scripts/run_experiments.py                # all experiments
    python scripts/run_experiments.py --only E1,E2   # subset
    python scripts/run_experiments.py --no-checkov   # skip the external baseline

Engine: policies/ (the TCaC rule set). Result files carry the suffix "_v2" for
historical reasons only. The ablation study (E10) is in experiments/ablation.py.

All raw outputs go to results/*.json; results/summary.json holds the numbers
quoted in the paper. Nothing in the paper is typed by hand.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib
import json
import math
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
RES = ROOT / "results"
RES.mkdir(exist_ok=True)
SCEN = ROOT / "examples" / "scenarios"
CANON = ROOT / "examples" / "scenarios_canonical"
EDGE = ROOT / "examples" / "edge_cases"
EXT = ROOT / "examples" / "external_plans"
REQS = ROOT / "config" / "requirements.yaml"

SOURCE_TYPES = {"law", "regulation", "standard", "benchmark", "internal_policy"}
MAPPING_GRADES = {"direct", "partial", "informative"}
POLICIES = [f"POL-{i:03d}" for i in range(1, 16)]
F, P = "FAILED", "PASSED"
I, NA = "INDETERMINATE", "NOT_APPLICABLE"


# ------------------------------------------------------------------ helpers
def load_requirements(engine_name: str = "v2") -> Dict[str, Any]:
    """Load the requirement catalogue."""
    path = REQS
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def get_engine(name: str):
    mod = importlib.import_module("policies.policy_engine")
    return mod


def load_plan_with(name: str, path: Path):
    """Use each engine's own loader, so loader robustness is part of what is measured."""
    mod = get_engine(name)
    return mod.load_plan(str(path))


def make_engine(engine_name: str):
    mod = get_engine(engine_name)
    return mod.PolicyEngine(load_requirements(engine_name))


def verdict(evidence: Dict[str, Any], policy: str, resource: str | None = None) -> str:
    """FAILED if any finding for (policy[, resource]) failed; PASSED if evaluated and none failed;
    MISSING if the engine produced no finding for that pair."""
    hits = [r for r in evidence["results"] if r["policy_id"] == policy
            and (resource is None or r["resource"] == resource)]
    if not hits and resource is not None:
        # plan-scoped findings (resource "plan") count for a resource they name in their evidence
        hits = [r for r in evidence["results"] if r["policy_id"] == policy and r["resource"] == "plan"
                and resource in json.dumps(r.get("evidence", {}))]
    if not hits:
        return "MISSING"
    if any(r["result"] == F for r in hits):
        return F
    if any(r["result"] == I for r in hits):
        return I
    return P


def confusion(pairs: List[Tuple[str, str]], indeterminate: str = "abstain") -> Dict[str, Any]:
    """pairs = (expected, predicted) with FAILED as the positive class; INDET expected are skipped.
    A predicted INDETERMINATE is, by `indeterminate`:
      'abstain' - left out of P/R/F1 and counted in `abstained` (coverage = decided / labelled);
      'fail'    - treated as FAILED (a gate that blocks on every undecided unit);
      'pass'    - treated as PASSED (a gate that ignores undecided units)."""
    tp = fp = fn = tn = ab = 0
    for exp, pred in pairs:
        if exp not in (F, P):
            continue
        if pred == I:
            if indeterminate == "abstain":
                ab += 1
                continue
            pred = F if indeterminate == "fail" else P
        pos = pred == F
        if exp == F and pos:
            tp += 1
        elif exp == F:
            fn += 1
        elif pos:
            fp += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    n = tp + tn + fp + fn
    acc = (tp + tn) / n if n else None
    spec = tn / (tn + fp) if tn + fp else None
    bacc = (rec + spec) / 2 if rec is not None and spec is not None else None
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = (tp * tn - fp * fn) / den if den else None
    pos, neg = tp + fn, tn + fp
    # all-positive baseline: predict FAILED for every unit
    base = {"precision": pos / n if n else None, "recall": 1.0 if pos else None,
            "f1": (2 * pos / (2 * pos + neg)) if pos else None, "balanced_accuracy": 0.5 if pos and neg else None}
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": n, "abstained": ab,
            "coverage": n / (n + ab) if n + ab else None, "positives": pos, "negatives": neg,
            "precision": prec, "recall": rec, "f1": f1, "accuracy": acc, "specificity": spec,
            "balanced_accuracy": bacc, "mcc": mcc,
            "precision_ci95": wilson(tp, tp + fp), "recall_ci95": wilson(tp, tp + fn),
            "specificity_ci95": wilson(tn, tn + fp), "all_positive_baseline": base}


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 4), round(c + h, 4)]


def cohen_kappa(a: List[str], b: List[str]) -> float | None:
    n = len(a)
    if n == 0:
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return None if pe == 1 else (po - pe) / (1 - pe)


def dump(name: str, obj: Any) -> None:
    (RES / name).write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")


# ------------------------------------------------------------------ canonical conversion
def to_canonical(flat: Dict[str, Any]) -> Dict[str, Any]:
    """Convert the prototype's flat scenario format to the `terraform show -json` shape.
    Sibling S3 resources whose literal `bucket` equals a bucket's name get the configuration
    reference a Terraform author would write (aws_s3_bucket.<name>.id)."""
    res = flat["resources"]
    names = {r["values"].get("bucket"): r["name"] for r in res if r["type"] == "aws_s3_bucket"}
    pv, cfg = [], []
    for r in res:
        pv.append({"address": r["address"], "mode": "managed", "type": r["type"], "name": r["name"],
                   "provider_name": "registry.terraform.io/hashicorp/aws", "schema_version": 0,
                   "values": r["values"]})
        ex = {}
        b = r["values"].get("bucket")
        if r["type"] != "aws_s3_bucket" and b in names:
            ex["bucket"] = {"references": [f"aws_s3_bucket.{names[b]}.id", f"aws_s3_bucket.{names[b]}"]}
        cfg.append({"address": r["address"], "mode": "managed", "type": r["type"], "name": r["name"],
                    "expressions": ex})
    rc = [{"address": r["address"], "mode": "managed", "type": r["type"], "name": r["name"],
           "change": {"actions": ["create"], "before": None, "after": r["values"], "after_unknown": {}}}
          for r in res]
    return {"format_version": "1.2", "terraform_version": flat.get("terraform_version", "1.6.0"),
            "planned_values": {"root_module": {"resources": pv}},
            "resource_changes": rc,
            "configuration": {"root_module": {"resources": cfg}}}


def build_canonical() -> List[Dict[str, Any]]:
    CANON.mkdir(exist_ok=True)
    manifest = json.loads((SCEN / "manifest.json").read_text(encoding="utf-8"))["scenarios"]
    for s in manifest:
        flat = json.loads((SCEN / s["file"]).read_text(encoding="utf-8"))
        (CANON / s["file"]).write_text(json.dumps(to_canonical(flat), indent=2), encoding="utf-8")
    return manifest


def scenario_class(s: Dict[str, Any]) -> str:
    n = len(s["expected_failed_policies"])
    if n == 0:
        return "compliant"
    if s["file"].startswith("01_"):
        return "catastrophic"
    if s["file"].startswith(("18_", "19_", "20_", "21_")):
        return "multi"
    return "single"


# ------------------------------------------------------------------ E1
def e1(engine_name: str) -> Dict[str, Any]:
    eng = make_engine(engine_name)
    manifest = build_canonical()
    out = {"engine": engine_name, "formats": {}}
    for fmt, d in (("flat", SCEN), ("canonical", CANON)):
        rows, pairs, by_class = [], [], defaultdict(list)
        for s in manifest:
            ev = eng.evaluate(load_plan_with(engine_name, d / s["file"]))
            exp_set = set(s["expected_failed_policies"])
            act_set = {r["policy_id"] for r in ev["results"] if r["result"] == F}
            for pid in POLICIES:
                exp = F if pid in exp_set else P
                pred = F if pid in act_set else P
                pairs.append((exp, pred))
                by_class[scenario_class(s)].append((exp, pred))
            rows.append({"file": s["file"], "class": scenario_class(s), "expected": sorted(exp_set),
                         "actual": sorted(act_set), "exact_match": exp_set == act_set,
                         "overall": ev["overall_result"]})
        out["formats"][fmt] = {
            "scenarios": len(manifest), "decisions": len(pairs),
            "exact_match_scenarios": sum(r["exact_match"] for r in rows),
            "confusion": confusion(pairs),
            "by_class": {k: dict(confusion(v), scenarios=sum(1 for r in rows if r["class"] == k))
                         for k, v in by_class.items()},
            "rows": rows}
    return out


# ------------------------------------------------------------------ E2
def e2(engine_name: str) -> Dict[str, Any]:
    eng = make_engine(engine_name)
    cases = json.loads((EDGE / "edge_manifest.json").read_text(encoding="utf-8"))["cases"]
    cat_file = EDGE / "edge_categories.json"
    cats = json.loads(cat_file.read_text(encoding="utf-8"))["categories"] if cat_file.exists() else {}
    cases = [dict(c, category=cats.get(c["id"], "uncategorised")) for c in cases]
    rows, pairs = [], []
    for c in cases:
        try:
            ev = eng.evaluate(load_plan_with(engine_name, EDGE / c["file"]))
            pred = verdict(ev, c["policy_id"], c["resource"])
            err = None
        except Exception as exc:  # loader/engine crash is a measured outcome
            pred, err = "CRASH", f"{type(exc).__name__}: {exc}"[:200]
        correct = (pred == c["expected"]) or (c["expected"] == P and pred == "MISSING")
        rows.append(dict(c, predicted=pred, correct=correct, abstained=(pred == I),
                         wrong=(not correct and pred != I), error=err))
        pairs.append((c["expected"], pred))
    by_pol = defaultdict(lambda: [0, 0])
    for r in rows:
        by_pol[r["policy_id"]][0] += r["correct"]
        by_pol[r["policy_id"]][1] += 1
    by_batch = {}
    for b in sorted({r.get("batch", "A-development") for r in rows}):
        br = [r for r in rows if r.get("batch", "A-development") == b]
        by_batch[b] = {"cases": len(br), "correct": sum(r["correct"] for r in br),
                       "abstained": sum(r["abstained"] for r in br), "wrong_ids": [r["id"] for r in br if r["wrong"]],
                       "crashes": sum(r["predicted"] == "CRASH" for r in br),
                       "confusion": confusion([(r["expected"], r["predicted"]) for r in br]),
                       "wrong": [r["id"] for r in br if not r["correct"]]}
    by_cat = defaultdict(lambda: {"cases": 0, "correct": 0, "abstained": 0, "wrong": 0, "failed_expected": 0})
    for r in rows:
        k = r.get("category", "uncategorised")
        by_cat[k]["cases"] += 1
        by_cat[k]["correct"] += r["correct"]
        by_cat[k]["abstained"] += r["abstained"]
        by_cat[k]["wrong"] += r["wrong"]
        by_cat[k]["failed_expected"] += r["expected"] == F
    return {"engine": engine_name, "cases": len(rows), "by_batch": by_batch, "by_category": dict(by_cat),
            "abstained": sum(r["abstained"] for r in rows), "wrong": sum(r["wrong"] for r in rows),
            "correct": sum(r["correct"] for r in rows),
            "crashes": sum(r["predicted"] == "CRASH" for r in rows),
            "missing": sum(r["predicted"] == "MISSING" for r in rows),
            "confusion": confusion(pairs),
            "by_policy": {k: {"correct": v[0], "cases": v[1]} for k, v in sorted(by_pol.items())},
            "rows": rows}


# ------------------------------------------------------------------ E3
def e3(engine_name: str) -> Dict[str, Any]:
    eng = make_engine(engine_name)
    labels = json.loads((EXT / "labels.json").read_text(encoding="utf-8"))["labels"]
    cache, rows = {}, []
    for lab in labels:
        f = lab["file"]
        if f not in cache:
            try:
                cache[f] = (eng.evaluate(load_plan_with(engine_name, EXT / f)), None)
            except Exception as exc:
                cache[f] = (None, f"{type(exc).__name__}: {exc}"[:200])
        ev, err = cache[f]
        pred = "CRASH" if ev is None else verdict(ev, lab["policy_id"], lab["resource"])
        rows.append(dict(lab, predicted=pred))
    pairs = [(r["expected"], r["predicted"]) for r in rows]
    fp_rows = [r for r in rows if r["expected"] == P and r["predicted"] == F]
    fn_rows = [r for r in rows if r["expected"] == F and r["predicted"] not in (F, I)]
    indet_rows = [r for r in rows if r["predicted"] == I]
    by_pol = {pid: confusion([(r["expected"], r["predicted"]) for r in rows if r["policy_id"] == pid])
              for pid in sorted({r["policy_id"] for r in rows})}
    by_batch = {}
    for b in sorted({r.get("batch", "A-development") for r in rows}):
        br = [r for r in rows if r.get("batch", "A-development") == b]
        by_batch[b] = {"files": len({r["file"] for r in br}), "units": len(br),
                       "indeterminate": sum(r["expected"] == "INDET" for r in br),
                       "confusion": confusion([(r["expected"], r["predicted"]) for r in br]),
                       "confusion_indet_as_fail": confusion([(r["expected"], r["predicted"]) for r in br], "fail"),
                       "confusion_indet_as_pass": confusion([(r["expected"], r["predicted"]) for r in br], "pass"),
                       "crash_units": sum(r["predicted"] == "CRASH" for r in br)}
    return {"engine": engine_name, "files": len(cache), "by_batch": by_batch,
            "file_errors": {f: e for f, (ev, e) in cache.items() if e},
            "units": len(rows), "indeterminate": sum(r["expected"] == "INDET" for r in rows),
            "confusion": confusion(pairs),
            "confusion_indet_as_fail": confusion(pairs, "fail"),
            "confusion_indet_as_pass": confusion(pairs, "pass"),
            "predicted_indeterminate": indet_rows,
            "missing_units": sum(r["predicted"] == "MISSING" for r in rows),
            "crash_units": sum(r["predicted"] == "CRASH" for r in rows),
            "false_positives": fp_rows, "false_negatives": fn_rows, "by_policy": by_pol,
            "rows": rows}


# ------------------------------------------------------------------ E4
def e4(engine_name: str, e1r, e2r) -> Dict[str, Any]:
    reqs = load_requirements(engine_name)["requirements"]
    mod = get_engine(engine_name)
    registry = mod.PolicyEngine.POLICY_REGISTRY
    tdir = ROOT / "tests"
    tests_txt = "".join(p.read_text(encoding="utf-8") for p in tdir.glob("test_*.py"))
    scen_fail = defaultdict(int)
    for r in e1r["formats"]["flat"]["rows"]:
        for pid in r["actual"]:
            scen_fail[pid] += 1
    edge_cov = Counter(r["policy_id"] for r in e2r["rows"])
    fields = ["legal_or_policy_clause", "technical_control", "source_framework", "severity",
              "mapped_policy_id", "remediation"]
    per_req, links_ok, links_total = [], 0, 0
    for rid, r in reqs.items():
        pid = r.get("mapped_policy_id")
        checks = {
            "clause_present": bool(r.get("legal_or_policy_clause")),
            "control_present": bool(r.get("technical_control")),
            "source_present": bool(r.get("source_framework")),
            "source_typed_and_graded": bool(r.get("sources")) and all(
                src.get("type") in SOURCE_TYPES and src.get("mapping") in MAPPING_GRADES for src in r["sources"]),
            "rule_registered": pid in registry,
            "rule_has_named_test": (pid or "") in tests_txt,
            "triggered_by_authored_scenario": scen_fail.get(pid, 0) > 0,
            "covered_by_edge_case": edge_cov.get(pid, 0) > 0,
        }
        links_total += len(checks)
        links_ok += sum(checks.values())
        per_req.append({"requirement": rid, "policy": pid, **checks})
    orphan_rules = [p for p in registry if p not in {r.get("mapped_policy_id") for r in reqs.values()}]
    dup = [p for p, c in Counter(r.get("mapped_policy_id") for r in reqs.values()).items() if c > 1]
    agg = {k: sum(1 for x in per_req if x[k]) for k in per_req[0] if k not in ("requirement", "policy")}
    return {"engine": engine_name, "requirements": len(reqs), "rules": len(registry),
            "orphan_rules": orphan_rules, "requirements_sharing_a_rule": dup,
            "link_checks_passed": links_ok, "link_checks_total": links_total,
            "link_completeness": links_ok / links_total, "per_check": agg, "per_requirement": per_req}


# ------------------------------------------------------------------ E5
FINDING_FIELDS = ["requirement_id", "policy_id", "source_framework", "legal_or_policy_clause",
                  "technical_control", "resource", "result", "severity", "reason", "remediation", "evidence"]


def e5(engine_name: str) -> Dict[str, Any]:
    eng = make_engine(engine_name)
    manifest = json.loads((SCEN / "manifest.json").read_text(encoding="utf-8"))["scenarios"]
    total = complete = 0
    missing_by_field = Counter()
    reports = []
    for s in manifest:
        ev = eng.evaluate(load_plan_with(engine_name, SCEN / s["file"]))
        reports.append(ev)
        for f in ev["results"]:
            total += 1
            miss = [k for k in FINDING_FIELDS if k not in f or f[k] in (None, "") or
                    (k == "evidence" and not isinstance(f[k], dict))]
            missing_by_field.update(miss)
            complete += not miss
    # evidence with an empty evidence dict is kept "complete" (dict present) but counted separately
    empty_ev = sum(1 for ev in reports for f in ev["results"] if f.get("evidence") == {})
    # determinism: same input -> identical verdict payload (ignoring scan_id/timestamp)
    strip = lambda ev: json.dumps(ev["results"], sort_keys=True)
    det = all(strip(eng.evaluate(load_plan_with(engine_name, SCEN / s["file"]))) == strip(r)
              for s, r in zip(manifest, reports))
    # input binding: does the report carry digests of plan/catalogue/engine, and do they change on tamper?
    base = load_plan_with(engine_name, SCEN / "00_baseline_compliant.json")
    ev0 = eng.evaluate(base)
    prov = ev0.get("provenance")
    binding = {"provenance_block_present": prov is not None}
    if prov:
        tampered = copy.deepcopy(base)
        tampered["resources"][0]["values"]["acl"] = "public-read"
        ev1 = eng.evaluate(tampered)
        binding.update({
            "fields": sorted(prov.keys()),
            "plan_digest_changes_on_tamper": ev1["provenance"]["plan_sha256"] != prov["plan_sha256"],
            "catalogue_digest_stable": ev1["provenance"]["requirements_sha256"] == prov["requirements_sha256"],
            "report_digest_verifies": verify_report_digest(ev0),
        })
    return {"engine": engine_name, "findings": total, "complete_findings": complete,
            "field_completeness": complete / total if total else None,
            "missing_by_field": dict(missing_by_field), "findings_with_empty_evidence_dict": empty_ev,
            "deterministic_replay": det, "input_binding": binding}


def verify_report_digest(ev: Dict[str, Any]) -> bool:
    prov = ev.get("provenance") or {}
    claimed = prov.get("report_sha256")
    if not claimed:
        return False
    body = dict(ev)
    body["provenance"] = {k: v for k, v in prov.items() if k != "report_sha256"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest() == claimed


# ------------------------------------------------------------------ E6 / E8
def e6(engine_name: str, reps: int = 200) -> Dict[str, Any]:
    eng = make_engine(engine_name)
    manifest = json.loads((SCEN / "manifest.json").read_text(encoding="utf-8"))["scenarios"]
    per = {}
    alls = []
    plans = [(s["file"], load_plan_with(engine_name, SCEN / s["file"])) for s in manifest]
    ext = EXT / "plan__tfplan.json"
    try:
        plans.append(("external:plan__tfplan.json (55 resources)", load_plan_with(engine_name, ext)))
    except Exception:
        pass
    for name, pl in plans:
        for _ in range(10):
            eng.evaluate(pl)
        ts = []
        for _ in range(reps):
            t0 = time.perf_counter_ns()
            eng.evaluate(pl)
            ts.append((time.perf_counter_ns() - t0) / 1e6)
        per[name] = {"median_ms": statistics.median(ts), "p95_ms": sorted(ts)[int(0.95 * len(ts)) - 1],
                     "min_ms": min(ts), "max_ms": max(ts)}
        if not name.startswith("external"):
            alls.extend(ts)
    return {"engine": engine_name, "reps_per_plan": reps,
            "authored_all": {"n": len(alls), "median_ms": statistics.median(alls),
                             "p95_ms": sorted(alls)[int(0.95 * len(alls)) - 1], "max_ms": max(alls)},
            "per_plan": per}


def scaled_plan(n_copies: int) -> Dict[str, Any]:
    base = json.loads((SCEN / "00_baseline_compliant.json").read_text(encoding="utf-8"))
    out = {"format_version": "1.2", "resources": []}
    for i in range(n_copies):
        for r in copy.deepcopy(base["resources"]):
            r["name"] = f"{r['name']}_{i}"
            r["address"] = f"{r['type']}.{r['name']}"
            if "bucket" in r["values"]:
                r["values"]["bucket"] = f"{r['values']['bucket']}-{i}"
            out["resources"].append(r)
    return out


def e8(engine_name: str) -> Dict[str, Any]:
    eng = make_engine(engine_name)
    rows = []
    for copies in (1, 10, 50, 100, 200, 500, 1000):
        pl = scaled_plan(copies)
        n = len(pl["resources"])
        reps = 20 if n <= 1000 else (5 if n <= 5000 else 3)
        eng.evaluate(pl)
        ts = []
        for _ in range(reps):
            t0 = time.perf_counter()
            ev = eng.evaluate(pl)
            ts.append(time.perf_counter() - t0)
        rows.append({"resources": n, "reps": reps, "median_s": statistics.median(ts),
                     "findings": len(ev["results"]), "overall": ev["overall_result"]})
    # log-log slope over the largest four sizes
    pts = [(math.log(r["resources"]), math.log(r["median_s"])) for r in rows[-4:]]
    mx = sum(x for x, _ in pts) / len(pts)
    my = sum(y for _, y in pts) / len(pts)
    slope = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
    return {"engine": engine_name, "rows": rows, "loglog_slope_largest4": slope}


# ------------------------------------------------------------------ E7
def _wall(cmd: List[str], n: int, cwd: Path, offline: bool = True) -> Dict[str, Any]:
    pre = ["unshare", "-rn"] if offline and shutil.which("unshare") else []
    ts, rcs = [], []
    env = dict(os.environ, BC_SKIP_MAPPING="TRUE", PYTHONDONTWRITEBYTECODE="1")
    for _ in range(n):
        t0 = time.perf_counter()
        p = subprocess.run(pre + cmd, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        ts.append(time.perf_counter() - t0)
        rcs.append(p.returncode)
    return {"n": n, "median_s": statistics.median(ts), "p95_s": sorted(ts)[max(0, int(0.95 * n) - 1)],
            "min_s": min(ts), "exit_codes": sorted(set(rcs))}


def e7(engine_name: str, with_checkov: bool) -> Dict[str, Any]:
    py = sys.executable
    tmp = Path(tempfile.mkdtemp())
    compliant = SCEN / "00_baseline_compliant.json"
    broken = SCEN / "01_baseline_all_broken.json"
    main = "main.py"
    reqs = REQS
    out = {"engine": engine_name}
    out["python_startup"] = _wall([py, "-c", "pass"], 30, ROOT)
    out["tcac_cli_compliant"] = _wall([py, main, "scan", "-i", str(compliant), "-r", str(reqs),
                                       "-o", str(tmp / "a.json")], 30, ROOT)
    out["tcac_cli_broken"] = _wall([py, main, "scan", "-i", str(broken), "-r", str(reqs),
                                    "-o", str(tmp / "b.json"), "--report", str(tmp / "b.md")], 30, ROOT)
    ext = EXT / "plan__tfplan.json"
    out["tcac_cli_external55"] = _wall([py, main, "scan", "-i", str(ext), "-r", str(reqs),
                                        "-o", str(tmp / "c.json")], 30, ROOT)
    if with_checkov and shutil.which("checkov"):
        ck = ["checkov", "--framework", "terraform_plan", "-o", "json", "--skip-download", "-f"]
        out["checkov_cli_compliant_canonical"] = _wall(ck + [str(CANON / "00_baseline_compliant.json")], 10, ROOT)
        out["checkov_cli_external55"] = _wall(ck + [str(ext)], 10, ROOT)
    out["tcac_cli_overhead_over_python_s"] = out["tcac_cli_compliant"]["median_s"] - out["python_startup"]["median_s"]
    return out


# ------------------------------------------------------------------ E9 (Checkov baseline)
CKV_MAP = {
    "POL-001": ["CKV_AWS_19"], "POL-002": ["CKV2_AWS_6", "CKV_AWS_20", "CKV_AWS_57"],
    "POL-004": ["CKV_AWS_62"], "POL-005": ["CKV_AWS_67", "CKV_AWS_251"], "POL-006": ["CKV_AWS_21"],
    "POL-007": ["CKV_AWS_18"], "POL-008": ["CKV_AWS_24", "CKV_AWS_25"], "POL-009": ["CKV_AWS_277"],
    "POL-011": ["CKV_AWS_286"], "POL-012": ["CKV_AWS_3"], "POL-013": ["CKV_AWS_16"],
    "POL-014": ["CKV_AWS_36"], "POL-015": ["CKV_AWS_379"],
}
CKV_NOTES = {
    "POL-003": "no built-in equivalent (organisation-specific tag schema; custom policy needed)",
    "POL-005": "CKV_AWS_67/251 evaluate existing trails only; absence of any trail cannot be expressed as a per-resource check",
    "POL-010": "no built-in equivalent for 'no aws_iam_access_key in code' (CKV_AWS_348 targets root keys, CKV_AWS_273 IAM users)",
    "POL-015": "CKV_AWS_379 is attached to aws_s3_bucket_acl in the 3.3.19 catalogue; weak equivalence",
}


def run_checkov(path: Path) -> Dict[str, Any]:
    pre = ["unshare", "-rn"] if shutil.which("unshare") else []
    env = dict(os.environ, BC_SKIP_MAPPING="TRUE")
    p = subprocess.run(pre + ["checkov", "-f", str(path), "--framework", "terraform_plan", "-o", "json",
                              "--skip-download"], capture_output=True, text=True, env=env)
    try:
        d = json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"error": (p.stderr or p.stdout)[-300:], "failed": [], "passed": []}
    d = d[0] if isinstance(d, list) else d
    r = d.get("results", {})
    norm = lambda c: (c["check_id"], c["resource"])
    return {"failed": [norm(c) for c in r.get("failed_checks", [])],
            "passed": [norm(c) for c in r.get("passed_checks", [])],
            "summary": d.get("summary")}


def ck_verdict(ck: Dict[str, Any], pid: str, resource: str | None) -> str:
    ids = set(CKV_MAP.get(pid, []))
    if not ids:
        return "NO_EQUIVALENT"
    def match(res):
        return resource is None or res == resource or res.split("[")[0] == resource.split("[")[0]
    if any(c in ids and match(r) for c, r in ck["failed"]):
        return F
    if any(c in ids and match(r) for c, r in ck["passed"]):
        return P
    return "MISSING"


def e9(e1_v2, e3_v2) -> Dict[str, Any]:
    manifest = build_canonical()
    # authored corpus, scenario-level
    rows, per_pol = [], defaultdict(list)
    for s in manifest:
        ck = run_checkov(CANON / s["file"])
        exp_set = set(s["expected_failed_policies"])
        tc_set = set(next(r for r in e1_v2["formats"]["canonical"]["rows"] if r["file"] == s["file"])["actual"])
        for pid in POLICIES:
            exp = F if pid in exp_set else P
            cv = ck_verdict(ck, pid, None)
            tv = F if pid in tc_set else P
            per_pol[pid].append((exp, cv, tv))
            rows.append({"file": s["file"], "policy": pid, "expected": exp, "checkov": cv, "tcac_v2": tv})
    comparable = [p for p in POLICIES if p in CKV_MAP]
    def summarise(triples):
        # units where TCaC abstains (INDETERMINATE) are reported separately and left out of agreement
        n_indet = sum(1 for _, _, t in triples if t == I)
        triples = [x for x in triples if x[2] != I]
        ck_pairs = [(e, c if c in (F, P) else P) for e, c, _ in triples]
        tc_pairs = [(e, t) for e, _, t in triples]
        return {"checkov": confusion(ck_pairs), "tcac_v2": confusion(tc_pairs),
                "kappa_checkov_vs_tcac": cohen_kappa([c if c in (F, P) else P for _, c, _ in triples],
                                                     [t if t in (F, P) else P for _, _, t in triples]),
                "checkov_not_evaluated": sum(1 for _, c, _ in triples if c not in (F, P)),
                "tcac_indeterminate_excluded": n_indet,
                "agree": sum((c if c in (F, P) else P) == (t if t in (F, P) else P) for _, c, t in triples),
                "units_compared": len(triples)}
    authored = summarise([t for p in comparable for t in per_pol[p]])
    authored["per_policy"] = {p: summarise(per_pol[p]) for p in comparable}
    # external corpus, resource-level
    ext_rows, cache = [], {}
    for r in e3_v2["rows"]:
        if r["file"] not in cache:
            cache[r["file"]] = run_checkov(EXT / r["file"])
        cv = ck_verdict(cache[r["file"]], r["policy_id"], r["resource"])
        ext_rows.append({**{k: r[k] for k in ("file", "resource", "policy_id", "expected")},
                         "checkov": cv, "tcac_v2": r["predicted"]})
    ext_cmp = [x for x in ext_rows if x["policy_id"] in CKV_MAP and x["expected"] in (F, P)]
    external = summarise([(x["expected"], x["checkov"], x["tcac_v2"]) for x in ext_cmp])
    external["units"] = len(ext_cmp)
    external["checkov_parse_errors"] = {f: c.get("error") for f, c in cache.items() if c.get("error")}
    return {"mapping": CKV_MAP, "no_or_weak_equivalent": CKV_NOTES,
            "comparable_policies": comparable, "authored": authored, "external": external,
            "rows_authored": rows, "rows_external": ext_rows}


# ------------------------------------------------------------------ main
def env_info() -> Dict[str, Any]:
    info = {"python": sys.version.split()[0], "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(), "cpu_count": os.cpu_count()}
    try:
        info["checkov"] = subprocess.run(["checkov", "--version"], capture_output=True, text=True).stdout.strip()
    except FileNotFoundError:
        info["checkov"] = None
    info["pyyaml"] = yaml.__version__
    return info


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="E1,E2,E3,E4,E5,E6,E7,E8,E9")
    ap.add_argument("--no-checkov", action="store_true")
    ap.add_argument("--summarize", action="store_true", help="rebuild results/summary.json from results/*.json only")
    a = ap.parse_args()
    if a.summarize:
        summary = {"environment": env_info(), "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        for f in sorted(RES.glob("e*_*.json")):
            ex, eng = f.stem.split("_", 1)
            summary.setdefault(ex.upper(), {})["x" if eng == "checkov" else eng] = strip_rows(
                json.loads(f.read_text()), keep_rows=(ex == "e8"))
        (RES / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        print("summary rebuilt ->", RES / "summary.json")
        return
    only = set(a.only.split(","))
    summary = json.loads((RES / "summary.json").read_text()) if (RES / "summary.json").exists() else {}
    summary["environment"] = env_info()
    summary["generated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    R = {}
    for eng in ("v2",):
        for ex, fn in (("E1", e1), ("E2", e2), ("E3", e3)):
            if ex in only:
                R[(ex, eng)] = fn(eng)
                dump(f"{ex.lower()}_{eng}.json", R[(ex, eng)])
                print(ex, eng, "done")
        if "E4" in only:
            e1r = R.get(("E1", eng)) or json.loads((RES / f"e1_{eng}.json").read_text())
            e2r = R.get(("E2", eng)) or json.loads((RES / f"e2_{eng}.json").read_text())
            R[("E4", eng)] = e4(eng, e1r, e2r)
            dump(f"e4_{eng}.json", R[("E4", eng)])
        for ex, fn in (("E5", e5), ("E6", e6), ("E8", e8)):
            if ex in only:
                R[(ex, eng)] = fn(eng)
                dump(f"{ex.lower()}_{eng}.json", R[(ex, eng)])
                print(ex, eng, "done")
        if "E7" in only:
            R[("E7", eng)] = e7(eng, with_checkov=(eng == "v2" and not a.no_checkov))
            dump(f"e7_{eng}.json", R[("E7", eng)])
            print("E7", eng, "done")
    if "E9" in only and not a.no_checkov:
        e1v2 = R.get(("E1", "v2")) or json.loads((RES / "e1_v2.json").read_text())
        e3v2 = R.get(("E3", "v2")) or json.loads((RES / "e3_v2.json").read_text())
        R[("E9", "x")] = e9(e1v2, e3v2)
        dump("e9_checkov.json", R[("E9", "x")])
        print("E9 done")
    # compact summary (strip row-level data)
    for (ex, eng), v in R.items():
        summary.setdefault(ex, {})[eng] = strip_rows(v, keep_rows=(ex == "E8"))
    (RES / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print("summary ->", RES / "summary.json")


def strip_rows(v, keep_rows: bool = False):
    if keep_rows:
        return v
    if isinstance(v, dict):
        return {k: strip_rows(x) for k, x in v.items()
                if k not in ("rows", "rows_authored", "rows_external", "per_requirement", "false_positives",
                             "false_negatives", "per_plan")}
    return v


if __name__ == "__main__":
    main()
