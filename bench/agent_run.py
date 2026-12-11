"""Record the agent run the benchmark scores: tier 3 plus the skeptic on every
labelled advisory the rules left open. The agent is given advisory ids only,
never the labels. Needs ANTHROPIC_API_KEY (or `ant auth login`).

    python bench/agent_run.py            # all three projects
    python bench/agent_run.py --dry-run  # list what it would decide, no API calls
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from bench.run import store_verdicts  # noqa: E402
from vexgraph import agent, vex  # noqa: E402
from vexgraph.store import DEFAULT_STORE, Store  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=str(DEFAULT_STORE))
    ap.add_argument("--project", action="append", help="limit to these projects")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    cases = json.loads((HERE / "labels.json").read_text(encoding="utf-8"))["cases"]
    db = Store(args.store)
    cleared = store_verdicts(db, cases, tiers={"1", "2"})
    todo: dict[str, list[str]] = {}
    for c, done in zip(cases, cleared):
        if not done and (not args.project or c["project"] in args.project):
            todo.setdefault(c["project"], []).append(c["vuln"])
    for pid, ids in todo.items():
        print(f"{pid}: {len(ids)} advisories -> {', '.join(ids)}", file=sys.stderr)
    if args.dry_run:
        return 0
    if not agent.available():
        print("Set ANTHROPIC_API_KEY (or run `ant auth login`).", file=sys.stderr)
        return 2

    total: dict = {}
    for pid, ids in todo.items():
        print(f"\n== {pid} ({agent.MODEL}) ==", file=sys.stderr)
        r = agent.triage_project(db, pid, vulns=ids)
        vex.save_run(db, pid, "triage", f"Benchmark triage {pid}", r)
        for k, v in r["usage"].items():
            total[k] = total.get(k, 0) + v
        objections = sum(1 for s in r.get("skeptic", []) if s["verdict"] and s["verdict"].get("sustained"))
        print(f"{len(r['trace'])} tool calls, {len(r.get('skeptic', []))} skeptic reviews "
              f"({objections} sustained), est. ${r['cost_usd']}", file=sys.stderr)
        print(r["answer"])
    print(f"\nTotal tokens {total}  est. cost ${agent.cost_usd(total)} ({agent.MODEL})", file=sys.stderr)
    db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
