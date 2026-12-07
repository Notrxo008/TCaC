"""Per-rule agreement between Checkov 3.3.19 and TCaC (from results/e9_checkov.json).

Agreement = both tools give the same verdict on a unit (a unit that a tool did
not evaluate, e.g. an egress rule, counts as PASS for that tool). The divergence notes were written after
inspecting the diverging units and Checkov's `evaluated_keys` in its JSON output.

    python experiments/checkov_per_rule.py  ->  results/e9_per_rule.json
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_experiments import cohen_kappa  # noqa: E402

F, P = "FAILED", "PASSED"
NOTES = {
    "POL-001": "CKV_AWS_19 passes buckets that declare no encryption (S3 default encryption); REQ-001 requires declared SSE",
    "POL-005": "CKV_AWS_67/251 evaluate existing trails; a plan with no trail is not flagged",
    "POL-007": "CKV_AWS_18 passes buckets whose plan holds an empty inline logging block",
    "POL-011": "CKV_AWS_286 misses a lone iam:PassRole on *, and flags a policy granting lambda:*/ec2:* on *",
    "POL-015": "no Checkov check evaluates a TLS-deny bucket policy on aws_s3_bucket (CKV_AWS_379 targets bucket ACLs)",
}


def main():
    e9 = json.loads((ROOT / "results" / "e9_checkov.json").read_text())
    out = {}
    ind = defaultdict(int)
    for part, key, pk in (("authored", "rows_authored", "policy"), ("real", "rows_external", "policy_id")):
        d = defaultdict(list)
        for x in e9[key]:
            if x[pk] not in e9["mapping"] or x["expected"] not in (F, P):
                continue
            if x["tcac_v2"] == "INDETERMINATE":
                ind[(part, x[pk])] += 1      # TCaC abstains: reported, not compared
                continue
            c = x["checkov"] if x["checkov"] in (F, P) else P
            t = x["tcac_v2"] if x["tcac_v2"] in (F, P) else P
            d[x[pk]].append((c, t))
        for pid, v in d.items():
            out.setdefault(pid, {"rule": pid, "checkov_ids": e9["mapping"][pid], "note": NOTES.get(pid, "")})
            out[pid][part] = {"units": len(v), "agree": sum(c == t for c, t in v),
                              "tcac_indeterminate_excluded": ind.get((part, pid), 0),
                              "kappa": cohen_kappa([c for c, _ in v], [t for _, t in v])}
    rows = [out[k] for k in sorted(out)]
    totals = {part: {"units": sum(r[part]["units"] for r in rows if part in r),
                     "agree": sum(r[part]["agree"] for r in rows if part in r),
                     "tcac_indeterminate_excluded": sum(v for (pt, _), v in ind.items() if pt == part)}
              for part in ("authored", "real")}
    (ROOT / "results" / "e9_per_rule.json").write_text(json.dumps({"rows": rows, "totals": totals}, indent=1),
                                                         encoding="utf-8")
    print(totals)
    for r in rows:
        print(r["rule"], r.get("authored"), r.get("real"), r["note"][:60])


if __name__ == "__main__":
    main()
