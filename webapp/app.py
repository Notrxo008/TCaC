"""Flask web frontend for the Traceable Compliance-as-Code prototype.

Wraps the existing CLI policy engine in a multi-page web UI:
    - Dashboard with charts + findings table
    - Upload / paste scan page
    - Requirements catalogue browser
    - Persistent scan history

The Flask app is a thin presentation layer; all policy logic remains in
the `policies/` package so the CLI and the website share one engine.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

# Make the project root importable when Flask runs from anywhere.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from policies.policy_engine import PolicyEngine  # noqa: E402
from policies.report import render_markdown  # noqa: E402


REQUIREMENTS_PATH = ROOT / "config" / "requirements.yaml"
HISTORY_DIR = ROOT / "webapp" / "data" / "history"
HISTORY_DIR.mkdir(parents=True, exist_ok=True)
SCENARIOS_DIR = ROOT / "examples" / "scenarios"
SCENARIOS_MANIFEST = SCENARIOS_DIR / "manifest.json"


def create_app() -> Flask:
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.secret_key = "compliance-as-code-prototype-dev-key"
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB upload cap

    # ----------------------------------------------------------------- helpers

    def load_requirements() -> Dict[str, Any]:
        with open(REQUIREMENTS_PATH, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh)

    def save_history(evidence: Dict[str, Any], source_label: str) -> str:
        scan_id = evidence["scan_id"]
        record = {
            "scan_id": scan_id,
            "timestamp": evidence["timestamp"],
            "source": source_label,
            "overall_result": evidence["overall_result"],
            "summary": evidence["summary"],
            "evidence": evidence,
        }
        path = HISTORY_DIR / f"{scan_id}.json"
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
        return scan_id

    def load_history() -> List[Dict[str, Any]]:
        records: List[Dict[str, Any]] = []
        for f in sorted(HISTORY_DIR.glob("*.json"), reverse=True):
            try:
                with open(f, "r", encoding="utf-8") as fh:
                    records.append(json.load(fh))
            except (json.JSONDecodeError, OSError):
                continue
        return records

    def load_scan(scan_id: str) -> Optional[Dict[str, Any]]:
        path = HISTORY_DIR / f"{scan_id}.json"
        if not path.exists():
            return None
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def severity_counts(results: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
        buckets = {
            s: {"passed": 0, "failed": 0}
            for s in ("Critical", "High", "Medium", "Low")
        }
        for r in results:
            sev = r.get("severity", "Low")
            if sev not in buckets:
                buckets[sev] = {"passed": 0, "failed": 0}
            if r.get("result") not in ("PASSED", "FAILED"):
                continue  # INDETERMINATE / NOT_APPLICABLE are listed, not counted
            key = "passed" if r.get("result") == "PASSED" else "failed"
            buckets[sev][key] += 1
        return buckets

    def run_scan(plan: Dict[str, Any], source_label: str) -> Dict[str, Any]:
        requirements = load_requirements()
        engine = PolicyEngine(requirements)
        evidence = engine.evaluate(plan)
        save_history(evidence, source_label)
        return evidence

    # ----------------------------------------------------------- jinja helpers

    @app.context_processor
    def inject_globals() -> Dict[str, Any]:
        return {
            "now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "history_count": len(list(HISTORY_DIR.glob("*.json"))),
        }

    # ----------------------------------------------------------------- routes

    @app.route("/")
    def index():
        history = load_history()
        latest = history[0] if history else None
        return render_template(
            "index.html",
            latest=latest,
            history=history[:5],
            requirements=load_requirements().get("requirements", {}),
        )

    @app.route("/scan", methods=["GET", "POST"])
    def scan_view():
        if request.method == "GET":
            samples = {}
            for label, path in [
                ("compliant", ROOT / "examples" / "compliant_plan.json"),
                ("non_compliant", ROOT / "examples" / "non_compliant_plan.json"),
            ]:
                if path.exists():
                    with open(path, "r", encoding="utf-8") as fh:
                        samples[label] = fh.read()
            return render_template("scan.html", samples=samples)

        # POST: accept either uploaded file or pasted JSON.
        plan: Optional[Dict[str, Any]] = None
        source_label = "unknown"

        if "plan_file" in request.files and request.files["plan_file"].filename:
            upload = request.files["plan_file"]
            try:
                plan = json.load(upload.stream)
                source_label = f"upload:{upload.filename}"
            except json.JSONDecodeError as exc:
                flash(f"Uploaded file is not valid JSON: {exc}", "error")
                return redirect(url_for("scan_view"))
        else:
            pasted = (request.form.get("plan_json") or "").strip()
            if not pasted:
                flash("No file uploaded and no JSON pasted.", "error")
                return redirect(url_for("scan_view"))
            try:
                plan = json.loads(pasted)
                source_label = "pasted"
            except json.JSONDecodeError as exc:
                flash(f"Pasted JSON is invalid: {exc}", "error")
                return redirect(url_for("scan_view"))

        # Reject anything that isn't a Terraform plan-shaped object.
        if not isinstance(plan, dict):
            flash(
                "Input must be a JSON object (a Terraform plan), not a "
                f"{type(plan).__name__}. Example: " + '{"resources": [...]}',
                "error",
            )
            return redirect(url_for("scan_view"))
        if "resources" not in plan and "planned_values" not in plan:
            flash(
                "JSON object is missing both 'resources' and 'planned_values' — "
                "this does not look like a Terraform plan.",
                "error",
            )
            return redirect(url_for("scan_view"))

        evidence = run_scan(plan, source_label)
        return redirect(url_for("result_view", scan_id=evidence["scan_id"]))

    @app.route("/results/<scan_id>")
    def result_view(scan_id: str):
        record = load_scan(scan_id)
        if not record:
            abort(404)
        evidence = record["evidence"]
        results = evidence.get("results", [])
        return render_template(
            "result.html",
            record=record,
            evidence=evidence,
            results=results,
            severity=severity_counts(results),
        )

    @app.route("/results/<scan_id>/evidence.json")
    def result_json(scan_id: str):
        record = load_scan(scan_id)
        if not record:
            abort(404)
        return jsonify(record["evidence"])

    @app.route("/results/<scan_id>/report.md")
    def result_markdown(scan_id: str):
        record = load_scan(scan_id)
        if not record:
            abort(404)
        md = render_markdown(record["evidence"])
        path = HISTORY_DIR / f"{scan_id}.md"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(md)
        return send_file(
            path,
            mimetype="text/markdown",
            as_attachment=True,
            download_name=f"{scan_id}.md",
        )

    @app.route("/requirements")
    def requirements_view():
        reqs = load_requirements().get("requirements", {})
        # Pull the policy registry so the page shows the rule each req maps to.
        from policies.policy_engine import PolicyEngine as _PE
        policy_descriptions = {
            pid: spec["description"] for pid, spec in _PE.POLICY_REGISTRY.items()
        }
        return render_template(
            "requirements.html",
            requirements=reqs,
            policy_descriptions=policy_descriptions,
        )

    @app.route("/history")
    def history_view():
        return render_template("history.html", history=load_history())

    @app.route("/scenarios")
    def scenarios_view():
        if not SCENARIOS_MANIFEST.exists():
            return render_template("scenarios.html", scenarios=[])
        with open(SCENARIOS_MANIFEST, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
        return render_template("scenarios.html", scenarios=manifest.get("scenarios", []))

    @app.route("/scenarios/<name>/scan", methods=["POST"])
    def scenarios_scan(name: str):
        # Defend against path traversal — only allow basenames present on disk.
        target = SCENARIOS_DIR / name
        if not target.exists() or target.parent != SCENARIOS_DIR:
            abort(404)
        with open(target, "r", encoding="utf-8") as fh:
            plan = json.load(fh)
        evidence = run_scan(plan, f"scenario:{name}")
        return redirect(url_for("result_view", scan_id=evidence["scan_id"]))

    @app.route("/matrix")
    def matrix_view():
        matrix_path = ROOT / "evidence" / "matrix" / "matrix.json"
        if not matrix_path.exists():
            return render_template("matrix.html", rows=[], policy_ids=[],
                                   stats={"total": 0, "matched": 0})
        with open(matrix_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        rows = data.get("scenarios", [])
        policy_ids = sorted(
            PolicyEngine.POLICY_REGISTRY.keys(),
            key=lambda p: int(p.split("-")[1]),
        )
        stats = {
            "total": len(rows),
            "matched": sum(1 for r in rows if r.get("match")),
        }
        return render_template("matrix.html", rows=rows, policy_ids=policy_ids, stats=stats)

    @app.route("/matrix/run", methods=["POST"])
    def matrix_run():
        """Re-run the coverage matrix on demand."""
        import subprocess
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "run_matrix.py")],
            cwd=str(ROOT), check=False,
        )
        flash("Coverage matrix re-generated.", "success")
        return redirect(url_for("matrix_view"))

    @app.route("/history/<scan_id>/delete", methods=["POST"])
    def history_delete(scan_id: str):
        for ext in ("json", "md"):
            p = HISTORY_DIR / f"{scan_id}.{ext}"
            if p.exists():
                p.unlink()
        flash(f"Deleted scan {scan_id}.", "success")
        return redirect(url_for("history_view"))

    @app.route("/api/scan", methods=["POST"])
    def api_scan():
        """Programmatic JSON endpoint — useful from CI or curl."""
        if not request.is_json:
            return jsonify({"error": "Expected application/json body."}), 400
        plan = request.get_json(silent=True)
        if not isinstance(plan, dict):
            return jsonify({"error": "Body must be a JSON object."}), 400
        if "resources" not in plan and "planned_values" not in plan:
            return jsonify({
                "error": "JSON object is missing both 'resources' and 'planned_values'.",
            }), 400
        evidence = run_scan(plan, "api")
        return jsonify(evidence), (
            200 if evidence["overall_result"] == "PASSED" else 422
        )

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("404.html"), 404

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
