"""Rules-only triage (no LLM, no key) on popular open-source apps.

    VEXGRAPH_STORE=/tmp/survey python bench/survey.py

Writes bench/survey.json and prints a markdown table. Tiers 1 and 2 only, so
every number here is reproducible without an API key. Uses a separate store
so the committed demo store stays small.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import date
from pathlib import Path

from vexgraph import scan, vex
from vexgraph.store import Store

APPS = [
    ("https://github.com/louislam/uptime-kuma", "Uptime Kuma"),
    ("https://github.com/node-red/node-red", "Node-RED"),
    ("https://github.com/jitsi/jitsi-meet", "Jitsi Meet"),
    ("https://github.com/Kong/insomnia", "Insomnia"),
    ("https://github.com/wekan/wekan", "Wekan"),
    ("https://github.com/bitwarden/clients", "Bitwarden clients"),
    ("https://github.com/netbox-community/netbox", "NetBox"),
    ("https://github.com/healthchecks/healthchecks", "Healthchecks"),
    ("https://github.com/searxng/searxng", "SearXNG"),
    ("https://github.com/dgtlmoon/changedetection.io", "changedetection.io"),
]
OUT = Path(__file__).parent / "survey.json"


def main() -> None:
    db = Store()
    rows = []
    for url, name in APPS:
        t = time.time()
        try:
            r = scan.scan_url(db, url, name, maintainers=False)
        except Exception as exc:  # one broken repo should not sink the survey
            print(f"skip {name}: {exc}", file=sys.stderr)
            continue
        vex.run_rules(db, r["project"])
        f = vex.funnel(db, r["project"])
        trunc = db.run("MATCH (p:Project {id: $p}) RETURN p.code_truncated AS t", {"p": r["project"]})[0]["t"]
        rows.append({"app": name, "url": url, "project": r["project"], "releases": r["releases"],
                     "source_files": r["source_files"], "code_truncated": bool(trunc), **f,
                     "seconds": round(time.time() - t, 1)})
        print(f"{name}: {f['advisories']} advisories, {f['tier1']} cleared, {rows[-1]['seconds']} s", file=sys.stderr)
    total = sum(r["advisories"] for r in rows)
    cleared = sum(r["tier1"] for r in rows)
    OUT.write_text(json.dumps({"date": date.today().isoformat(), "apps": rows,
                               "advisories": total, "cleared_by_rules": cleared}, indent=2), encoding="utf-8")
    print("| App | Packages | Advisories | Cleared by rules | Pre-screened, still open | Open |")
    print("|---|---|---|---|---|---|")
    for r in rows:
        note = " (code scan capped: reachability rules off)" if r["code_truncated"] else ""
        print(f"| [{r['app']}]({r['url']}){note} | {r['releases']} | {r['advisories']} | {r['tier1']} | {r['tier2']} | {r['open']} |")
    if total:
        print(f"\n{cleared} of {total} advisories ({100 * cleared // total}%) cleared by rules alone.")


if __name__ == "__main__":
    main()
