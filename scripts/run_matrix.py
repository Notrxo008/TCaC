"""Automated coverage-matrix runner.

Scans every scenario in examples/scenarios/ against the active policy
catalogue and produces:

    evidence/matrix/matrix.json   — machine-readable per-scenario results
    evidence/matrix/matrix.csv    — flat table for analysis
    evidence/matrix/matrix.md     — Markdown summary for the paper
    evidence/matrix/matrix.html   — styled HTML page for browser viewing

Usage:
    python scripts/run_matrix.py
"""

from __future__ import annotations

import csv
import html
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policies.policy_engine import PolicyEngine  # noqa: E402

SCENARIOS_DIR = ROOT / "examples" / "scenarios"
MANIFEST_PATH = SCENARIOS_DIR / "manifest.json"
REQUIREMENTS_PATH = ROOT / "config" / "requirements.yaml"
OUT_DIR = ROOT / "evidence" / "matrix"
OUT_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------- core
def load_manifest() -> Dict[str, Any]:
    with open(MANIFEST_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_requirements() -> Dict[str, Any]:
    with open(REQUIREMENTS_PATH, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def scan_scenario(engine: PolicyEngine, file_path: Path) -> Dict[str, Any]:
    with open(file_path, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    return engine.evaluate(plan)


def policies_that_failed(evidence: Dict[str, Any]) -> List[str]:
    failed = sorted({
        r["policy_id"] for r in evidence.get("results", [])
        if r.get("result") == "FAILED"
    })
    return failed


# ---------------------------------------------------------------- output
def write_json(rows: List[Dict[str, Any]]) -> None:
    with open(OUT_DIR / "matrix.json", "w", encoding="utf-8") as fh:
        json.dump({"scenarios": rows}, fh, indent=2)


def write_csv(rows: List[Dict[str, Any]], policy_ids: List[str]) -> None:
    with open(OUT_DIR / "matrix.csv", "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["scenario", "name", "overall", "passed", "failed",
                         "expected_failed", "actual_failed", "match"] + policy_ids)
        for r in rows:
            row = [
                r["file"], r["name"], r["overall_result"],
                r["summary"]["passed"], r["summary"]["failed"],
                ";".join(r["expected_failed_policies"]),
                ";".join(r["actual_failed_policies"]),
                "yes" if r["match"] else "no",
            ]
            for pid in policy_ids:
                row.append(r["per_policy"].get(pid, "-"))
            writer.writerow(row)


def write_markdown(rows: List[Dict[str, Any]], policy_ids: List[str],
                   stats: Dict[str, int]) -> None:
    lines: List[str] = []
    lines.append("# Coverage Matrix")
    lines.append("")
    lines.append(f"- **Scenarios:** {stats['total']}")
    lines.append(f"- **Matched expectations:** {stats['matched']} / {stats['total']}")
    lines.append(f"- **Active policies:** {len(policy_ids)}")
    lines.append("")
    lines.append("## Per-scenario results")
    lines.append("")
    lines.append("| Scenario | Overall | Expected failures | Actual failures | Match |")
    lines.append("|----------|---------|-------------------|-----------------|-------|")
    for r in rows:
        lines.append(
            f"| `{r['file']}` — {r['name']} | "
            f"**{r['overall_result']}** | "
            f"{', '.join(r['expected_failed_policies']) or '_(none)_'} | "
            f"{', '.join(r['actual_failed_policies']) or '_(none)_'} | "
            f"{'✅' if r['match'] else '❌'} |"
        )
    lines.append("")
    lines.append("## Policy × Scenario matrix")
    lines.append("")
    header = "| Scenario | " + " | ".join(policy_ids) + " |"
    sep = "|----------|" + "|".join(["---"] * len(policy_ids)) + "|"
    lines.append(header)
    lines.append(sep)
    for r in rows:
        cells = []
        for pid in policy_ids:
            v = r["per_policy"].get(pid, "-")
            if v == "FAILED": cells.append("❌")
            elif v == "PASSED": cells.append("✅")
            else: cells.append("·")
        lines.append(f"| `{r['file']}` | " + " | ".join(cells) + " |")
    with open(OUT_DIR / "matrix.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def write_html(rows: List[Dict[str, Any]], policy_ids: List[str],
               stats: Dict[str, int]) -> None:
    def cell(v: str) -> str:
        if v == "FAILED": return '<td class="fail">×</td>'
        if v == "PASSED": return '<td class="pass">✓</td>'
        return '<td class="na">·</td>'

    def row_html(r: Dict[str, Any]) -> str:
        cells = "".join(cell(r["per_policy"].get(pid, "-")) for pid in policy_ids)
        match_icon = '<span class="ok">✓ match</span>' if r["match"] else '<span class="bad">✗ mismatch</span>'
        return (
            f'<tr>'
            f'<td class="file"><strong>{html.escape(r["file"])}</strong>'
            f'<div class="muted">{html.escape(r["name"])}</div></td>'
            f'<td><span class="badge {"badge-pass" if r["overall_result"]=="PASSED" else "badge-fail"}">'
            f'{r["overall_result"]}</span></td>'
            f'{cells}'
            f'<td>{match_icon}</td>'
            f'</tr>'
        )

    header_cells = "".join(f'<th>{p}</th>' for p in policy_ids)
    body = "\n".join(row_html(r) for r in rows)
    page = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Coverage Matrix</title>
<style>
  body {{ font-family: 'Inter', system-ui, sans-serif; margin: 32px; color: #0f1b2d; background: #f4f6fb; }}
  h1 {{ margin-top: 0; }}
  .stats {{ display: flex; gap: 16px; margin: 16px 0 24px; }}
  .stat {{ background: #fff; border: 1px solid #e2e7f0; border-radius: 10px; padding: 14px 18px; box-shadow: 0 1px 2px rgba(15,27,45,.06); }}
  .stat strong {{ display: block; font-size: 24px; }}
  .stat span {{ color: #6b7892; font-size: 12px; text-transform: uppercase; letter-spacing: .4px; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #e2e7f0; border-radius: 10px; overflow: hidden; box-shadow: 0 1px 2px rgba(15,27,45,.06); }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid #eef1f7; text-align: center; font-size: 13px; }}
  th {{ background: #eef1f7; font-weight: 600; color: #3c4a63; font-size: 11px; text-transform: uppercase; letter-spacing: .4px; }}
  td.file {{ text-align: left; min-width: 280px; }}
  td.muted, .muted {{ color: #6b7892; font-size: 12px; }}
  td.pass {{ color: #047857; font-weight: 700; }}
  td.fail {{ color: #b91c1c; font-weight: 700; }}
  td.na   {{ color: #c9d2e3; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .badge-pass {{ background: #d1fae5; color: #047857; }}
  .badge-fail {{ background: #fee2e2; color: #b91c1c; }}
  .ok {{ color: #047857; font-weight: 600; }}
  .bad {{ color: #b91c1c; font-weight: 600; }}
  caption {{ caption-side: top; text-align: left; padding: 8px 0; color: #6b7892; }}
</style>
</head><body>
<h1>Compliance-as-Code Coverage Matrix</h1>
<div class="stats">
  <div class="stat"><span>Scenarios</span><strong>{stats['total']}</strong></div>
  <div class="stat"><span>Matched expectations</span><strong>{stats['matched']} / {stats['total']}</strong></div>
  <div class="stat"><span>Active policies</span><strong>{len(policy_ids)}</strong></div>
</div>
<table>
  <thead><tr><th>Scenario</th><th>Overall</th>{header_cells}<th>Match</th></tr></thead>
  <tbody>
    {body}
  </tbody>
</table>
</body></html>"""
    with open(OUT_DIR / "matrix.html", "w", encoding="utf-8") as fh:
        fh.write(page)


# ---------------------------------------------------------------- main
def main() -> int:
    manifest = load_manifest()
    requirements = load_requirements()
    engine = PolicyEngine(requirements)
    policy_ids = sorted(PolicyEngine.POLICY_REGISTRY.keys(),
                        key=lambda p: int(p.split("-")[1]))

    rows: List[Dict[str, Any]] = []
    stats = {"total": 0, "matched": 0}

    for sc in manifest["scenarios"]:
        file_path = SCENARIOS_DIR / sc["file"]
        evidence = scan_scenario(engine, file_path)
        actual_failed = policies_that_failed(evidence)
        expected_failed = sc["expected_failed_policies"]
        match = set(actual_failed) == set(expected_failed)

        per_policy: Dict[str, str] = {pid: "PASSED" for pid in policy_ids}
        # Default everything to PASSED; only flip what's actually in results.
        for r in evidence["results"]:
            pid = r["policy_id"]
            if r["result"] == "FAILED":
                per_policy[pid] = "FAILED"

        rows.append({
            "file": sc["file"],
            "name": sc["name"],
            "description": sc["description"],
            "overall_result": evidence["overall_result"],
            "summary": evidence["summary"],
            "expected_failed_policies": expected_failed,
            "actual_failed_policies": actual_failed,
            "match": match,
            "per_policy": per_policy,
        })
        stats["total"] += 1
        if match:
            stats["matched"] += 1

    write_json(rows)
    write_csv(rows, policy_ids)
    write_markdown(rows, policy_ids, stats)
    write_html(rows, policy_ids, stats)

    # Console summary.
    print()
    print(f"Coverage matrix run complete: {stats['matched']}/{stats['total']} matched expectations.")
    print(f"Outputs written to: {OUT_DIR}")
    for r in rows:
        marker = "OK " if r["match"] else "!! "
        print(f"  {marker}{r['file']:<38}  expected={r['expected_failed_policies'] or '[]'}  "
              f"actual={r['actual_failed_policies'] or '[]'}")
    print()

    return 0 if stats["matched"] == stats["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
