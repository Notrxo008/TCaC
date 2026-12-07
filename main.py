"""CLI entrypoint for the Traceable Compliance-as-Code prototype.

Usage:
    python main.py scan --input examples/non_compliant_plan.json \
        --requirements config/requirements.yaml \
        --output evidence/evidence.json

    python main.py report --evidence evidence/evidence.json \
        --output evidence/report.md
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict

import yaml

from policies.policy_engine import (EXIT_CODES, PolicyEngine, load_plan, sign_report,
                                    verify_report, verify_signature)
from policies.report import render_markdown


# ANSI colour codes — kept tiny so we don't pull a dependency just for output.
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


def _load_requirements(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _print_summary(evidence: Dict[str, Any]) -> None:
    summary = evidence.get("summary", {})
    overall = evidence.get("overall_result", "UNKNOWN")
    colour = _GREEN if overall == "PASSED" else _RED

    print()
    print(f"{_BOLD}Scan ID:{_RESET} {evidence.get('scan_id')}")
    print(f"{_BOLD}Timestamp:{_RESET} {evidence.get('timestamp')}")
    print(
        f"{_BOLD}Overall Result:{_RESET} {colour}{overall}{_RESET}  "
        f"({summary.get('passed', 0)} passed / {summary.get('failed', 0)} failed / "
        f"{summary.get('indeterminate', 0)} indeterminate / {summary.get('not_applicable', 0)} n/a "
        f"out of {summary.get('total_checks', 0)})"
    )
    print()
    print(f"{_BOLD}Findings:{_RESET}")
    print("-" * 100)

    for r in evidence.get("results", []):
        result = r.get("result")
        rcolour = {"PASSED": _GREEN, "FAILED": _RED, "INDETERMINATE": _YELLOW}.get(result, "")
        sev = r.get("severity", "")
        sev_colour = _RED if sev in ("Critical", "High") else _YELLOW
        print(
            f"  [{rcolour}{result:6}{_RESET}] "
            f"{sev_colour}{sev:<8}{_RESET} "
            f"{r.get('requirement_id')} / {r.get('policy_id')}  "
            f"-> {r.get('resource')}"
        )
        print(f"           reason     : {r.get('reason')}")
        if result in ("FAILED", "INDETERMINATE"):
            print(f"           remediation: {r.get('remediation')}")
    print("-" * 100)


def cmd_scan(args: argparse.Namespace) -> int:
    requirements = _load_requirements(args.requirements)
    plan = load_plan(args.input)
    engine = PolicyEngine(requirements)
    evidence = engine.evaluate(plan)
    if args.sign_key:
        with open(args.sign_key, "rb") as fh:
            sign_report(evidence, fh.read(), key_id=args.key_id or "")

    _print_summary(evidence)

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(evidence, fh, indent=2)
        print(f"\nAudit evidence written to: {args.output}")

    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)) or ".", exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(evidence))
        print(f"Markdown report written to:  {args.report}")

    # CI gate: 0 = no FAILED/INDETERMINATE, 1 = any FAILED, 2 = only INDETERMINATE (review).
    code = EXIT_CODES.get(evidence.get("overall_result"), 1)
    if code == 2 and args.on_indeterminate == "fail":
        return 1
    if code == 2 and args.on_indeterminate == "pass":
        return 0
    return code


def cmd_verify(args: argparse.Namespace) -> int:
    with open(args.evidence, "r", encoding="utf-8") as fh:
        evidence = json.load(fh)
    digest_ok = verify_report(evidence)
    print(f"report_sha256 recomputed: {'OK' if digest_ok else 'MISMATCH'}")
    ok = digest_ok
    if args.public_key:
        with open(args.public_key, "rb") as fh:
            sig_ok = verify_signature(evidence, fh.read())
        print(f"Ed25519 signature: {'VALID' if sig_ok else 'INVALID or missing'}")
        ok = ok and sig_ok
    if args.plan:
        from policies.policy_engine import canonical_sha256
        plan_ok = canonical_sha256(load_plan(args.plan)) == (evidence.get("provenance") or {}).get("plan_sha256")
        print(f"plan_sha256 matches {args.plan}: {'YES' if plan_ok else 'NO'}")
        ok = ok and plan_ok
    return 0 if ok else 3


def cmd_report(args: argparse.Namespace) -> int:
    with open(args.evidence, "r", encoding="utf-8") as fh:
        evidence = json.load(fh)

    if args.format == "markdown":
        rendered = render_markdown(evidence)
    elif args.format == "json":
        rendered = json.dumps(evidence, indent=2)
    else:
        print(f"Unknown format: {args.format}", file=sys.stderr)
        return 2

    if args.output:
        os.makedirs(os.path.dirname(os.path.abspath(args.output)) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        print(f"Report written to: {args.output}")
    else:
        print(rendered)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Traceable Compliance-as-Code prototype — validates Terraform plan "
            "JSON against governance requirements and emits audit evidence."
        )
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a Terraform plan against policies.")
    p_scan.add_argument("--input", "-i", required=True,
                        help="Path to Terraform plan JSON.")
    p_scan.add_argument("--requirements", "-r", required=True,
                        help="Path to requirements YAML.")
    p_scan.add_argument("--output", "-o", default=None,
                        help="Where to write JSON audit evidence.")
    p_scan.add_argument("--report", default=None,
                        help="Optional path to also write a Markdown report.")
    p_scan.add_argument("--on-indeterminate", choices=["review", "fail", "pass"], default="review",
                        help="Exit status when there is no FAILED finding but at least one INDETERMINATE: "
                             "review -> 2 (default), fail -> 1, pass -> 0.")
    p_scan.add_argument("--sign-key", default=None,
                        help="PEM Ed25519 private key; attaches a detached signature to the evidence.")
    p_scan.add_argument("--key-id", default=None, help="Identifier of the signing key (recorded in the report).")
    p_scan.set_defaults(func=cmd_scan)

    p_verify = sub.add_parser("verify", help="Verify an evidence file (digest, optional signature and plan).")
    p_verify.add_argument("--evidence", "-e", required=True)
    p_verify.add_argument("--public-key", default=None, help="PEM Ed25519 public key.")
    p_verify.add_argument("--plan", default=None, help="Plan JSON the evidence claims to describe.")
    p_verify.set_defaults(func=cmd_verify)

    p_report = sub.add_parser("report", help="Render evidence as a report.")
    p_report.add_argument("--evidence", "-e", required=True,
                          help="Path to a previously generated evidence JSON file.")
    p_report.add_argument("--format", "-f", default="markdown",
                          choices=["markdown", "json"])
    p_report.add_argument("--output", "-o", default=None,
                          help="Where to write the report; prints to stdout if omitted.")
    p_report.set_defaults(func=cmd_report)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
