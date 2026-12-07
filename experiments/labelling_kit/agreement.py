"""Cohen's kappa between the released labels (rater 1) and a completed blind sheet (rater 2)."""
import csv, json, sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
lab = json.loads((ROOT / "examples/external_plans/labels.json").read_text(encoding="utf-8"))["labels"]
r1 = {(l["file"], l["resource"], l["policy_id"]): {"FAILED": "FAIL", "PASSED": "PASS"}.get(l["expected"], "INDET") for l in lab}
rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
a, b, dis = [], [], []
for r in rows:
    k = (r["file"], r["resource"], r["rule"])
    x, y = r1[k], r["label (PASS/FAIL/INDET)"].strip().upper()
    if not y:
        continue
    a.append(x); b.append(y)
    if x != y:
        dis.append((r["unit_id"], *k, x, y))
n = len(a)
po = sum(x == y for x, y in zip(a, b)) / n
ca, cb = Counter(a), Counter(b)
pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
print(f"units={n} observed agreement={po:.3f} kappa={(po - pe) / (1 - pe):.3f}")
for d in dis:
    print("disagree:", d)
