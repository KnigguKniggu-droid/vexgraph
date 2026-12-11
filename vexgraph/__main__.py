"""Command line: python -m vexgraph <command>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEMO = [
    ("https://github.com/OWASP/NodeGoat", "OWASP NodeGoat"),
    ("https://github.com/juice-shop/juice-shop", "OWASP Juice Shop"),
    ("https://github.com/adeyosemanputra/pygoat", "OWASP PyGoat"),
]


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(argv)
    except (KeyError, ValueError, FileNotFoundError) as exc:
        # A wrong project id, package, version or path is the user's typo, not a crash: say what to fix.
        # Exit 2, so a CI gate can tell "vexgraph failed to run" apart from `check`'s exit 1 ("risk found").
        msg = exc.args[0] if isinstance(exc, KeyError) and exc.args else exc
        if isinstance(exc, FileNotFoundError):
            msg = f"no such file or folder: {exc.filename}"
        if str(msg).startswith("no project"):
            msg = f"{str(msg).split(';')[0]}. Projects in the store: {', '.join(_project_ids()) or 'none'}"
        print(f"vexgraph: {msg}", file=sys.stderr)
        return 2


def _project_ids() -> list[str]:
    from .store import Store

    try:
        db = Store(read_only=True)
        try:
            return [r["id"] for r in db.run("MATCH (p:Project) RETURN p.id AS id ORDER BY id")]
        finally:
            db.close()
    except Exception:  # noqa: BLE001  only decorates an error message
        return []


def _run(argv: list[str] | None) -> int:
    ap = argparse.ArgumentParser(prog="vexgraph", description="Which vulnerable dependencies does your code actually reach?")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the web app on http://127.0.0.1:8000")
    mc = sub.add_parser("mcp", help="run the MCP server over stdio (read-only unless --write)")
    mc.add_argument("--write", action="store_true",
                    help="open the store writable so record_vex_decision can record proposals (also VEXGRAPH_MCP_WRITE=1)")
    s = sub.add_parser("scan", help="scan a repo URL, a local folder, or a lockfile")
    s.add_argument("target")
    s.add_argument("--name")
    s.add_argument("--no-maintainers", action="store_true")
    sub.add_parser("seed", help="scan the three OWASP demo projects")
    for name, hlp in [("rules", "run triage tiers 1 and 2"), ("funnel", "show the triage funnel"),
                      ("plan", "safe upgrade plan"), ("openvex", "print OpenVEX JSON"),
                      ("verify", "re-check every decision's file:line evidence; exit 1 if any fails")]:
        sub.add_parser(name, help=hlp).add_argument("project")
    t = sub.add_parser("triage", help="run the Claude agent (tier 3) on open advisories")
    t.add_argument("project")
    t.add_argument("-n", type=int, default=8)
    t.add_argument("--no-skeptic", action="store_true", help="skip the second agent that challenges not_affected calls")
    t.add_argument("--vulns", help="comma-separated advisory ids to decide, instead of letting the agent pick -n")
    t.add_argument("--learn", action="store_true",
                   help="decide the -n open advisories most like ones a person reviewed, reading those reviews first")
    rv = sub.add_parser("review", help="approve or reject the agent's proposed decisions, one by one")
    rv.add_argument("project", nargs="?", help="only this project (default: all)")
    a = sub.add_parser("ask", help="ask the agent a question")
    a.add_argument("project")
    a.add_argument("question")
    c = sub.add_parser("check", help="CI gate: exit 1 if any advisory is affected (or open, with --fail-on open)")
    c.add_argument("project")
    c.add_argument("--fail-on", choices=["affected", "open"], default="affected")
    c.add_argument("--baseline", help="fail only on advisories not already in this file (an earlier --write-baseline, or OpenVEX)")
    c.add_argument("--write-baseline", metavar="FILE", help="save today's failing advisories as the baseline and exit 0")
    m = sub.add_parser("simulate", help="what if the project installed package@version (rolled back)")
    m.add_argument("project")
    m.add_argument("package")
    m.add_argument("version")
    g = sub.add_parser("guard", help="check an install command for known advisories (Claude Code hook with --hook)")
    g.add_argument("command", nargs="?", default="")
    g.add_argument("--hook", action="store_true", help="read a PreToolUse event on stdin; exit 2 blocks the install")
    sf = sub.add_parser("sarif", help="SARIF 2.1.0 for GitHub Code Scanning: one alert per advisory at the importing file:line")
    sf.add_argument("project")
    sf.add_argument("-o", "--output", help="write to this file (default: stdout)")
    sf.add_argument("--fail-on", choices=["affected", "open", "never"], default="never",
                    help="exit 1 like `vexgraph check` (default never: upload first, gate separately)")
    e = sub.add_parser("export-static", help="write the UI and data to a folder for GitHub Pages")
    e.add_argument("out", nargs="?", default="docs")
    args = ap.parse_args(argv)

    if args.cmd == "serve":
        from .server import main as serve

        serve()
        return 0
    if args.cmd == "guard":
        from . import guard

        if args.hook:
            return guard.hook_main()
        print(json.dumps(guard.check(args.command), indent=2))
        return 0
    if args.cmd == "mcp":
        from .mcp_server import main as mcp

        mcp(write=args.write)
        return 0

    from .store import Store

    if args.cmd == "sarif":
        return _sarif(args, Store(read_only=True))
    db = Store()
    try:
        return _dispatch(args, db)
    finally:
        db.close()


def _dispatch(args, db) -> int:
    from . import agent, scan, vex

    out = lambda x: print(json.dumps(x, indent=2, default=str))  # noqa: E731

    if args.cmd == "scan":
        target = args.target
        if target.startswith(("http://", "https://")):
            r = scan.scan_url(db, target, args.name, maintainers=not args.no_maintainers)
        elif Path(target).is_dir():
            r = scan.scan_folder(db, target, args.name, maintainers=not args.no_maintainers)
        else:
            text = Path(target).read_text(encoding="utf-8-sig")
            r = scan.scan_text(db, text, target, args.name or Path(target).stem, f"file:{target}",
                               maintainers=not args.no_maintainers)
        r["rules"] = vex.run_rules(db, r["project"])
        out(r)
    elif args.cmd == "seed":
        for url, name in DEMO:
            r = scan.scan_url(db, url, name)
            r["rules"] = vex.run_rules(db, r["project"])
            out(r)
    elif args.cmd == "rules":
        out(vex.run_rules(db, args.project))
    elif args.cmd == "funnel":
        out(vex.funnel(db, args.project))
    elif args.cmd == "verify":
        r = vex.verify(db, args.project)
        out(r)
        return 1 if r["failed"] else 0
    elif args.cmd == "plan":
        out(vex.upgrade_plan(db, args.project))
    elif args.cmd == "openvex":
        out(vex.openvex(db, args.project))
    elif args.cmd == "simulate":
        out(vex.simulate_upgrade(db, args.project, args.package, args.version))
    elif args.cmd == "review":
        return review_loop(db, args.project)
    elif args.cmd in ("triage", "ask"):
        if not agent.available():
            print("Set ANTHROPIC_API_KEY (or run `ant auth login`) to use the agent.", file=sys.stderr)
            return 2
        if args.cmd == "triage":
            ids = [v.strip() for v in args.vulns.split(",") if v.strip()] if args.vulns else None
            if args.learn and not ids:
                targets = vex.relearn_targets(db, args.project, args.n)
                if not targets:
                    print("No open advisory resembles a reviewed one yet. Run `vexgraph review` first.", file=sys.stderr)
                    return 1
                for t in targets:
                    print(f"  {t['vuln']}  like {t['like']} ({t['review']}, similarity {t['score']})", file=sys.stderr)
                ids = [t["vuln"] for t in targets]
            r = agent.triage_project(db, args.project, args.n, skeptic=not args.no_skeptic, vulns=ids, learn=args.learn)
            vex.save_run(db, args.project, "triage", f"Auto-triage {args.project}", r)
        else:
            r = agent.ask(db, args.question, project=args.project)
            vex.save_run(db, args.project, "ask", args.question, r)
        for step in r["trace"]:
            print(f"  -> {step['tool']}({json.dumps(step['input'])[:120]})", file=sys.stderr)
        print(r["answer"])
        if r.get("usage"):
            print(f"tokens: {r['usage']}  est. cost: ${agent.cost_usd(r['usage'])} ({agent.MODEL})", file=sys.stderr)
    elif args.cmd == "check":
        f = vex.funnel(db, args.project)
        failing = vex.gate(db, args.project, args.fail_on)
        pending = len(failing) - f["affected"] - (f["open"] + f["under_investigation"] if args.fail_on == "open" else 0)
        print(f"{args.project}: {f['affected']} affected, {f['open']} open, {f['under_investigation']} under investigation, "
              f"{f['not_affected']} not affected ({f['stale']} stale decisions)"
              + (f"; {pending} of the not affected are agent proposals awaiting review, so they still count as open"
                 if pending > 0 else ""))
        if args.write_baseline:
            Path(args.write_baseline).write_text(json.dumps(
                {"project": args.project, "fail_on": args.fail_on, "failing": failing}, indent=1), encoding="utf-8")
            print(f"baseline: {len(failing)} advisories written to {args.write_baseline}")
            return 0
        if args.baseline:
            known = vex.baseline_ids(json.loads(Path(args.baseline).read_text(encoding="utf-8")))
            new = [x for x in failing if x["vuln"] not in known]
            for x in new:
                print(f"NEW  {x['vuln']}  {x['status']}  {x['severity'] or ''}")
            print(f"{len(new)} new since the baseline ({len(failing) - len(new)} already accepted)")
            return 1 if new else 0
        for x in failing:
            print(f"FAIL  {x['vuln']}  {x['status']}  {x['severity'] or ''}")
        print(f"{len(failing)} advisor{'y' if len(failing) == 1 else 'ies'} fail --fail-on {args.fail_on}" if failing else "pass")
        return 1 if failing else 0
    elif args.cmd == "export-static":
        from .static_export import export

        out(export(db, args.out))
    return 0

def _sarif(args, db) -> int:
    from . import vex
    from .sarif import sarif

    try:
        doc = sarif(db, args.project)
        failing = vex.gate(db, args.project, args.fail_on) if args.fail_on != "never" else []
    finally:
        db.close()
    text = json.dumps(doc, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        levels = [r["level"] for r in doc["runs"][0]["results"]]
        print(f"{args.output}: {levels.count('error')} error, {levels.count('warning')} warning, "
              f"{levels.count('note')} suppressed (not_affected)", file=sys.stderr)
    else:
        print(text)
    return 1 if failing else 0


def review_loop(db, project=None, ask=input, say=print) -> int:
    """Walk a person through each pending agent decision: the claim, its evidence, the skeptic's
    case, then approve, reject (with a reason) or skip. Each verdict is written as it is given."""
    from . import queries as Q, vex

    todo = vex.pending_reviews(db, project)
    if not todo:
        say("Nothing waiting for review.")
        return 0
    done = {"approved": 0, "rejected": 0}
    for n, d in enumerate(todo, 1):
        v = db.run("MATCH (v:Vuln {id: $id}) RETURN v.summary AS s, v.severity AS sev", {"id": d["vuln"]})[0]
        say(f"\n[{n}/{len(todo)}] {d['project']}  {d['vuln']}  ({v['sev'] or 'unknown'})  {v['s']}")
        say(f"  agent ({d['model'] or d['author']}): {d['status']}"
            + (f" / {d['justification']}" if d["justification"] else "") + (f"  [{d['review']}]" if d["review"] != "proposed" else ""))
        say(f"  why: {d['impact_statement'] or d['action_statement'] or ''}")
        if d["review"] == "needs_rereview":
            say(f"  sent back: {d['review_reason']}")
        for e in d["evidence"]:
            try:
                src = Q.read_source(db, d["project"], e["path"], max(1, (e["line"] or 1) - 1), (e["line"] or 1) + 1)
                say(f"  evidence {e['path']}:{e['line']}\n    " + src["lines"].replace("\n", "\n    "))
            except KeyError:
                say(f"  evidence {e['path']}:{e['line']} (file not in store)")
        for a in d["arguments"]:
            if a["role"] == "defender" and a["claim"] == d["impact_statement"]:
                continue  # the defender restates the decision, already shown above
            say(f"  {a['role']} ({'sustained' if a['sustained'] else 'not sustained'}): {a['claim']}")
        if d.get("audit"):
            say(f"  second check, {d['audit_by']}: {d['audit']}. {d['audit_reason']}")
        while True:
            c = ask("  [a]pprove, [r]eject, [s]kip, [q]uit? ").strip().lower()[:1]
            if c in ("a", "r", "s", "q"):
                break
        if c == "q":
            break
        if c == "s":
            continue
        if c == "a":
            vex.review(db, d["id"], "approved", ask("  note (optional): ").strip())
            done["approved"] += 1
        else:
            reason = ""
            while not reason:
                reason = ask("  why is it wrong? (the next agent run reads this): ").strip()
            r = vex.review(db, d["id"], "rejected", reason)
            done["rejected"] += 1
            if r.get("tainted"):
                say(f"  {len(r['tainted'])} later decision(s) leaned on this one and are back for review.")
    say(f"\n{done['approved']} approved, {done['rejected']} rejected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
