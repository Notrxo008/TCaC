"""Render machine-readable evidence as a human-readable Markdown report."""

from __future__ import annotations

from typing import Any, Dict, List
import json


_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def render_markdown(evidence: Dict[str, Any]) -> str:
    summary = evidence.get("summary", {})
    results: List[Dict[str, Any]] = evidence.get("results", [])

    lines: List[str] = []
    lines.append(f"# Compliance Audit Report — {evidence.get('scan_id', 'N/A')}")
    lines.append("")
    lines.append(f"- **Timestamp:** {evidence.get('timestamp', 'N/A')}")
    lines.append(f"- **Overall Result:** **{evidence.get('overall_result', 'N/A')}**")
    lines.append(
        f"- **Checks:** {summary.get('total_checks', 0)} total — "
        f"{summary.get('passed', 0)} passed, {summary.get('failed', 0)} failed, "
        f"{summary.get('indeterminate', 0)} indeterminate, {summary.get('not_applicable', 0)} not applicable"
    )
    lines.append("")

    # ----------------------------------------------------------------- summary
    lines.append("## Summary Table")
    lines.append("")
    lines.append(
        "| Result | Severity | Requirement | Policy | Resource | Reason |"
    )
    lines.append(
        "|--------|----------|-------------|--------|----------|--------|"
    )

    sorted_results = sorted(
        results,
        key=lambda r: (
            r.get("result") != "FAILED",
            _SEVERITY_ORDER.get(r.get("severity", "Low"), 99),
        ),
    )
    for r in sorted_results:
        lines.append(
            f"| {r.get('result')} | {r.get('severity')} | {r.get('requirement_id')} "
            f"| {r.get('policy_id')} | `{r.get('resource')}` | "
            f"{_escape(r.get('reason', ''))} |"
        )
    lines.append("")

    # ----------------------------------------------------------------- details
    lines.append("## Detailed Findings (with full traceability)")
    lines.append("")
    for r in sorted_results:
        lines.append(
            f"### {r.get('result')} — {r.get('requirement_id')} / {r.get('policy_id')} "
            f"— `{r.get('resource')}`"
        )
        lines.append("")
        lines.append(f"- **Severity:** {r.get('severity')}")
        lines.append(f"- **Source Framework:** {r.get('source_framework')}")
        lines.append(
            f"- **Legal / Policy Clause:** {r.get('legal_or_policy_clause')}"
        )
        lines.append(f"- **Technical Control:** {r.get('technical_control')}")
        lines.append(f"- **Reason:** {r.get('reason')}")
        lines.append(f"- **Remediation:** {r.get('remediation')}")
        lines.append("- **Evidence:**")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(r.get("evidence", {}), indent=2))
        lines.append("```")
        lines.append("")

    return "\n".join(lines)


def _escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")
