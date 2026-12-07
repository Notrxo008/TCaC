"""Watch mode — re-run scans / matrix automatically when files change.

Usage:
    # Watch everything (recommended for development of policies + samples):
    python scripts/watch.py

    # Watch a single plan and re-scan it:
    python scripts/watch.py --plan examples/scenarios/01_baseline_all_broken.json

The watcher uses only the standard library (mtime polling), so no extra
dependencies are required. Press Ctrl+C to stop.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Iterable, Set

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

WATCH_GLOBS = (
    "policies/**/*.py",
    "config/**/*.yaml",
    "examples/**/*.json",
    "examples/scenarios/**/*.py",
)


def snapshot(globs: Iterable[str]) -> Dict[Path, float]:
    files: Dict[Path, float] = {}
    for g in globs:
        for p in ROOT.glob(g):
            if p.is_file() and "__pycache__" not in p.parts and "history" not in p.parts:
                try:
                    files[p] = p.stat().st_mtime
                except FileNotFoundError:
                    continue
    return files


def diff(before: Dict[Path, float], after: Dict[Path, float]) -> Set[Path]:
    changed = {p for p in after if before.get(p) != after[p]}
    removed = set(before) - set(after)
    return changed | removed


def run_full_suite() -> None:
    print("\n" + "=" * 78)
    print(f"[{time.strftime('%H:%M:%S')}] Change detected — re-running suite")
    print("=" * 78)
    steps = [
        ("Regenerating scenarios", ["python", "examples/scenarios/_generate.py"]),
        ("Running coverage matrix", ["python", "scripts/run_matrix.py"]),
        ("Running pytest",          ["python", "-m", "pytest", "-q"]),
    ]
    for label, cmd in steps:
        print(f"\n▶ {label}: {' '.join(cmd)}")
        rc = subprocess.call(cmd, cwd=str(ROOT))
        if rc != 0:
            print(f"  ↳ exited with code {rc}")
            return
    print("\n✅ All checks green.")


def run_single_plan(plan_path: Path) -> None:
    print("\n" + "=" * 78)
    print(f"[{time.strftime('%H:%M:%S')}] {plan_path.name} changed — re-scanning")
    print("=" * 78)
    subprocess.call(
        ["python", "main.py", "scan",
         "--input", str(plan_path),
         "--requirements", "config/requirements.yaml"],
        cwd=str(ROOT),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Auto-rescan on file changes.")
    parser.add_argument("--plan", help="Watch a single plan and re-scan only it.")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="Polling interval in seconds.")
    args = parser.parse_args()

    if args.plan:
        plan_path = (ROOT / args.plan) if not Path(args.plan).is_absolute() else Path(args.plan)
        if not plan_path.exists():
            print(f"Plan not found: {plan_path}", file=sys.stderr)
            return 1
        globs = (str(plan_path.relative_to(ROOT)), "policies/**/*.py", "config/**/*.yaml")
        runner = lambda: run_single_plan(plan_path)
        print(f"Watching {plan_path.name} + policies/ + config/ …")
    else:
        globs = WATCH_GLOBS
        runner = run_full_suite
        print("Watching policies/, config/, examples/ …")

    before = snapshot(globs)
    runner()
    print("\n(Watching for changes — Ctrl+C to stop.)")
    try:
        while True:
            time.sleep(args.interval)
            after = snapshot(globs)
            if diff(before, after):
                runner()
                print("\n(Watching for changes — Ctrl+C to stop.)")
                before = after
    except KeyboardInterrupt:
        print("\nStopped.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
