"""Score triage strategies against the hand-labelled advisories in labels.json.

    python bench/run.py                         # current store
    python bench/run.py --before /path/store    # add a column for an older store

A strategy "clears" an advisory when it says not_affected. Clearing an
advisory whose truth is `affected` is a silently wrong not_affected: the
worst outcome, because nobody looks at it again.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vexgraph import vex
from vexgraph.store import DEFAULT_STORE, Store

HERE = Path(__file__).parent


def import_only(db: Store, pid: str, package: str) -> bool:
    """The usual 'reachability' shortcut: clear unless app code imports the package directly."""
    rows = db.run(
        """MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile)-[i:IMPORTS]->(pk:Package {name: $n})
        WHERE NOT f.test AND NOT (size(i.symbols) = 1 AND i.symbols[0] = '(string)')
        RETURN count(f) AS n""",
        {"pid": pid, "n": package},
    )
    return rows[0]["n"] == 0


def store_verdicts(db: Store, cases: list[dict], tiers: set[str] | None = None) -> list[bool]:
    """True = cleared by the current decision. With tiers, only decisions from
    those tiers count, and anything else is left open (not cleared)."""
    cur = {pid: vex.current(db, pid) for pid in {c["project"] for c in cases}}
    out = []
    for c in cases:
        d = cur[c["project"]].get(c["vuln"])
        if tiers is not None and d is not None and d["tier"] not in tiers:
            d = None
        out.append(bool(d and d["status"] == "not_affected"))
    return out


def agent_verdicts(db: Store, cases: list[dict]) -> list[bool | None]:
    """The agent on what the rules left open: its newest tier-3 decision, after the
    skeptic (a refuted or rejected not_affected counts as kept open).
    None = no agent decision for that case (not scored)."""
    rules = store_verdicts(db, cases, tiers={"1", "2"})
    every = {pid: vex.decisions(db, pid) for pid in {c["project"] for c in cases}}
    out: list[bool | None] = []
    for c, ruled in zip(cases, rules):
        d = next((d for d in every[c["project"]] if d["vuln"] == c["vuln"] and d["tier"] == "3"
                  and not d["stale"]), None)
        if ruled or d is None:
            out.append(None)
        else:
            out.append(d["status"] == "not_affected" and d["review"] not in ("rejected", "refuted"))
    return out


def score(cases: list[dict], cleared: list[bool | None]) -> dict:
    pairs = [(c, x) for c, x in zip(cases, cleared) if x is not None]
    aff = [x for c, x in pairs if c["truth"] == "affected"]
    safe = [x for c, x in pairs if c["truth"] == "not_affected"]
    return {
        "scored": len(pairs),
        "silently_wrong_not_affected": sum(aff),
        "affected_kept_open": f"{len(aff) - sum(aff)}/{len(aff)}",
        "noise_cleared": f"{sum(safe)}/{len(safe)}",
        "precision_of_clears": round(sum(safe) / (sum(safe) + sum(aff)), 2) if sum(safe) + sum(aff) else "n/a (clears nothing)",
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--store", default=str(DEFAULT_STORE))
    ap.add_argument("--before", help="an older store to score as 'rules (before fix)'")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    cases = json.loads((HERE / "labels.json").read_text(encoding="utf-8"))["cases"]

    db = Store(args.store, read_only=True)
    columns = {
        "version match (Dependabot-style)": [False] * len(cases),
        "direct-import check only": [import_only(db, c["project"], c["package"]) for c in cases],
    }
    if args.before:
        columns["Vexgraph rules, before fix"] = store_verdicts(Store(args.before, read_only=True), cases)
    columns["Vexgraph rules (tiers 1-2)"] = store_verdicts(db, cases, tiers={"1", "2"})
    agent = agent_verdicts(db, cases)
    columns["Claude agent + skeptic, on what rules left open"] = agent
    if any(x is not None for x in agent):
        columns["Full pipeline (rules, then agent)"] = store_verdicts(db, cases)

    results = {name: score(cases, v) for name, v in columns.items()}
    misses = {name: [c["package"] + " " + c["vuln"] for c, x in zip(cases, v) if x and c["truth"] == "affected"]
              for name, v in columns.items()}
    if args.json:
        print(json.dumps({"results": results, "silently_wrong": misses}, indent=2))
        return
    print(f"{len(cases)} hand-labelled advisories "
          f"({sum(c['truth'] == 'affected' for c in cases)} affected, {sum(c['truth'] != 'affected' for c in cases)} not affected)\n")
    print("| Strategy | Silently wrong not_affected | Affected kept open | Noise cleared | Precision of clears |")
    print("|---|---|---|---|---|")
    for name, r in results.items():
        if r["scored"] == 0:
            print(f"| {name} | pending | pending | pending | pending |")
            continue
        print(f"| {name} | {r['silently_wrong_not_affected']} | {r['affected_kept_open']} | {r['noise_cleared']} | {r['precision_of_clears']} |")
    for name, m in misses.items():
        if m:
            print(f"\n{name} wrongly cleared: {', '.join(m)}")


if __name__ == "__main__":
    main()
