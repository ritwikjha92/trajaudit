from __future__ import annotations

import argparse
import json
import sys

from .audit import audit, load_trajectory


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trajaudit", description="Audit coding-agent trajectories (JSONL).")
    ap.add_argument("trajectory", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-below", type=float, default=0.5,
                    help="exit 1 if any score is below this (default 0.5)")
    args = ap.parse_args(argv)

    results, worst = {}, 1.0
    for path in args.trajectory:
        rep = audit(load_trajectory(path))
        results[path] = rep.to_dict()
        worst = min(worst, rep.score)
        if not args.json:
            print(f"== {path}: score {rep.score} ({rep.verdict}), {rep.steps} steps")
            for i in rep.issues:
                print(f"  step {i.step}: [{i.kind}] {i.detail}")
    if args.json:
        json.dump(results, sys.stdout, indent=2)
        print()
    return 1 if worst < args.fail_below else 0


if __name__ == "__main__":
    raise SystemExit(main())
