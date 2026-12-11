"""SARIF 2.1.0 export, so GitHub Code Scanning shows each advisory as an alert in the code.

One result per advisory the project installs, anchored where the graph says the app reaches it:
the source line that imports the vulnerable package, or else the import of the package on its
dependency chain that pulls it in (qs arrives through express, so the alert sits on
`require("express")`). An advisory no source file reaches is anchored on the lockfile, line 1,
so nothing silently disappears.

The VEX decision sets the level, read the way CI and OpenVEX read it (`vex.enforced`): affected is
an error, open or under_investigation a warning, and an enforced not_affected is a note carrying a
SARIF suppression with its justification, so it shows up as dismissed with the reason, not hidden.
An agent's unreviewed not_affected is still a warning, exactly as `vexgraph check` treats it.

Chains, reachability, imports and decisions all come from the existing helpers in queries.py and
vex.py; nothing here re-derives them. The output has no timestamps, so two runs on the same graph
produce the same bytes.
"""

from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

from . import __version__, queries as Q, vex
from .store import Store

REPO_URL = "https://github.com/KnigguKniggu-droid/vexgraph"
SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LOCKFILES = {"npm": "package-lock.json", "pypi": "requirements.txt"}
LEVELS = {"affected": "error", "open": "warning", "under_investigation": "warning", "not_affected": "note", "fixed": "note"}
TIERS = {"1": "tier 1 rule", "2": "tier 2 symbol pre-screen", "3": "tier 3 agent"}


def safe_url(url) -> str | None:
    """Only absolute http(s) links reach helpUri: advisory data must never smuggle in javascript: or file:."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
    except ValueError:
        return None
    return url if parts and parts.scheme in ("http", "https") and parts.netloc else None


def _split(key: str) -> tuple[str, str]:
    """'npm:@scope/name@1.2.3' -> ('@scope/name', '1.2.3')."""
    name, _, version = key.split(":", 1)[-1].rpartition("@")
    return name, version


def fingerprint(pid: str, vid: str, release: str) -> str:
    return hashlib.sha256(f"{pid}|{vid}|{release}".encode()).hexdigest()[:32]


def _location(path: str, line: int) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                                 "region": {"startLine": max(1, int(line or 1))}}}


def sarif(db: Store, pid: str) -> dict:
    proj = db.run("MATCH (p:Project {id: $pid}) RETURN p.ecosystem AS eco", {"pid": pid})
    if not proj:
        raise KeyError(f"no project '{pid}'; list_projects shows the ids")
    lockfile = LOCKFILES.get(proj[0]["eco"], "package-lock.json")
    by_vuln: dict[str, list[dict]] = {}
    for row in Q.vulns(db, pid):  # one row per (advisory, installed release)
        by_vuln.setdefault(row["id"], []).append(row)
    reach = Q.reachability(db, pid)
    current = vex.current(db, pid)
    usage: dict[str, list[dict]] = {}

    def imports(pkg: str) -> list[dict]:
        """App files before test files, files nearer the root (entry points like server.js) first,
        then by path, so the anchor never flips between runs."""
        if pkg not in usage:
            usage[pkg] = sorted(({"path": f["path"], "line": f["lines"][0], "test": bool(f["test"]), "package": pkg}
                                 for f in Q.code_usage(db, pid, pkg)["files"] if f["lines"]),
                                key=lambda f: (f["test"], f["path"].count("/"), f["path"], f["line"]))
        return usage[pkg]

    rules, results = [], []
    for vid in sorted(by_vuln):
        rows = sorted(by_vuln[vid], key=lambda r: r["release"])
        v = rows[0]
        info = reach.get(vid, {"level": "unreferenced", "via": []})
        chains = sorted(Q.chains(db, pid, vid, limit=6), key=lambda c: (len(c), c))
        # Who could carry the anchor: the vulnerable package itself, then the imported packages
        # that pull it in (most-imported first), then anything else on its shortest chains.
        cands = sorted({r["package"] for r in rows})
        cands += [x["package"] for x in sorted(info["via"], key=lambda x: (-len(x["files"]), x["package"]))]
        cands += [_split(k)[0] for c in chains for k in c[1:-1]]
        cands = list(dict.fromkeys(cands))
        anchor = next((f for test in (False, True) for pkg in cands for f in imports(pkg) if f["test"] == test), None)
        # Report the shortest chain through the anchored package, so the message and the anchor agree.
        chain = next((c for c in chains if anchor and anchor["package"] in {_split(k)[0] for k in c[1:]}),
                     chains[0] if chains else [pid, rows[0]["release"]])
        release = chain[-1]
        name, version = _split(release)

        d = current.get(vid)
        e = vex.enforced(d) if d else None
        status = e["status"] if e else "open"
        tier = TIERS.get(str(e["tier"]), "human") if e else "untriaged"
        review = (e.get("review") or "") if e else ""
        chain_text = " → ".join([chain[0]] + [f"{n}@{ver}" for n, ver in map(_split, chain[1:])])
        sev = (v["severity"] or "unknown") + (f", CVSS {v['score']}" if v["score"] else "")
        msg = [f"{vid} ({sev}) in {name}@{version}.",
               f"VEX: {status if e else 'open (no decision yet)'}, {tier}{f' ({review})' if review else ''}.",
               f"Chain: {chain_text}."]
        if anchor:
            msg.append(f"Imported at {anchor['path']}:{anchor['line']} ({anchor['package']}"
                       f"{', test file' if anchor['test'] else ''}); reach: {info['level']}.")
        else:
            msg.append(f"No source file imports a package on its chain, so it is anchored on {lockfile}; reach: {info['level']}.")
        evidence = [x for x in (e["evidence"] if e else []) if x.get("path") and x.get("line")]
        if evidence:
            msg.append("Decision evidence: " + ", ".join(f"{x['path']}:{x['line']}" for x in evidence) + ".")
        why = (e.get("impact_statement") or e.get("action_statement") or "") if e else ""
        if why:
            msg.append(f"Why: {why[:400]}{'…' if len(why) > 400 else ''}")

        cwes = [c for c in v["cwes"] if c]
        fixed = sorted({f for r in rows for f in (r["fixed_in"] or [])})
        summary = (v["summary"] or vid).strip()
        rule = {
            "id": vid,
            "name": vid,
            "shortDescription": {"text": summary},
            "fullDescription": {"text": f"{summary} Affects {', '.join(sorted({r['release'].split(':', 1)[-1] for r in rows}))}"
                                        + (f"; fixed in {', '.join(fixed)}." if fixed else ".")},
            "help": {"text": f"{summary}\n\nUpgrade to a fixed release" + (f" ({', '.join(fixed)})" if fixed else "")
                             + ", or record a VEX decision with evidence in Vexgraph."},
            "properties": {"tags": ["security", *cwes, *[f"external/cwe/cwe-{c.split('-')[-1]}" for c in cwes]][:20]},
        }
        if safe_url(v["url"]):
            rule["helpUri"] = v["url"]
        if v["score"]:
            rule["properties"]["security-severity"] = f"{float(v['score']):.1f}"
        rules.append(rule)

        fp = fingerprint(pid, vid, release)
        result = {
            "ruleId": vid,
            "ruleIndex": len(rules) - 1,
            "level": LEVELS[status],
            "message": {"text": " ".join(msg)},
            "locations": [_location(anchor["path"], anchor["line"]) if anchor else _location(lockfile, 1)],
            "partialFingerprints": {"vexgraph/v1": fp, "primaryLocationLineHash": fp},
            "properties": {"vexStatus": status, "tier": tier, "review": review or None, "reach": info["level"],
                           "chain": chain, "release": release, "releases": [r["release"] for r in rows],
                           "anchor": anchor},
        }
        if evidence:
            result["relatedLocations"] = [{**_location(x["path"], x["line"]), "id": i,
                                           "message": {"text": "VEX decision evidence"}} for i, x in enumerate(evidence)]
        if status in ("not_affected", "fixed"):
            result["suppressions"] = [{"kind": "external", "status": "accepted",
                                       "justification": f"{e.get('justification') or status}: {e.get('impact_statement') or ''}".strip()}]
        results.append(result)

    return {
        "$schema": SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Vexgraph", "informationUri": REPO_URL, "semanticVersion": __version__,
                                "version": __version__, "rules": rules}},
            "automationDetails": {"id": f"vexgraph/{pid}/"},
            "results": results,
            "properties": {"project": pid, "lockfile": lockfile},
        }],
    }
