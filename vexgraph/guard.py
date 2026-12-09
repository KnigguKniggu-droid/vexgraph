"""Install guard for coding agents: a Claude Code PreToolUse hook.

Before an agent runs `npm install x@1.2.3` or `pip install x==1.2.3`, look the
exact versions up in the advisory databases Vexgraph scans from. Known high or
critical advisories block the command (exit 2) and the reason goes back to the
agent, which can pick a fixed version instead.

    vexgraph guard 'npm install lodash@4.17.11'      # try it by hand
    # .claude/settings.json: see README, "Guard a coding agent's installs"
"""

from __future__ import annotations

import json
import re
import shlex
import sys

from . import http, ingest_npm, ingest_pypi
from .model import Release, Scan

BLOCK = {"critical", "high"}
NPM_CMD = re.compile(r"\b(npm|pnpm|yarn)\s+(install|i|add)\b")
PIP_CMD = re.compile(r"\b(pip3?|uv\s+pip|python3?\s+-m\s+pip)\s+install\b")


def _targets(command: str) -> list[tuple[str, str, str | None]]:
    """(ecosystem, name, version or None) for each package named on an install command."""
    out = []
    for part in re.split(r"&&|\|\||;", command):
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        joined = " ".join(words)
        eco = "npm" if NPM_CMD.search(joined) else "pypi" if PIP_CMD.search(joined) else None
        if not eco:
            continue
        idx = next(i for i, w in enumerate(words) if w in ("install", "i", "add"))
        for w in words[idx + 1:]:
            if w.startswith("-") or "/" in w and not w.startswith("@") or w.endswith((".txt", ".json")):
                continue
            if eco == "npm":
                name, _, ver = w.rpartition("@") if w.count("@") > (1 if w.startswith("@") else 0) else (w, "", "")
                out.append(("npm", name, ver or None))
            else:
                m = re.match(r"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?(?:==([\w.]+))?$", w)
                if m:
                    out.append(("pypi", m.group(1), m.group(2)))
    return out


def _npm_version(name: str, ver: str | None) -> str | None:
    if ver and re.fullmatch(r"\d+\.\d+\.\d+[\w.\-]*", ver):
        return ver
    doc = http.get_json(f"https://registry.npmjs.org/{name}/{ver or 'latest'}", use_cache=False)
    return (doc or {}).get("version")


def check(command: str) -> list[dict]:
    findings = []
    for eco, name, ver in _targets(command):
        if eco == "npm":
            version = _npm_version(name, ver)
            if not version:
                continue
            scan = Scan("guard", "guard", "npm", "guard")
            rel = Release("npm", name, version)
            scan.releases[rel.key] = rel
            ingest_npm.add_vulns(scan)
            vulns = [(v.id, v.severity, v.summary) for v in scan.vulns.values()]
        else:
            doc = ingest_pypi._release_json(name, ver)
            if not doc:
                continue
            version = doc["info"]["version"]
            vulns = []
            for adv in doc.get("vulnerabilities") or []:
                if adv.get("withdrawn"):
                    continue
                vid = next((a for a in adv.get("aliases", []) if a.startswith("GHSA-")), adv["id"])
                osv = http.get_json(ingest_pypi.OSV_BUCKET.format(vid)) or {}
                sev = ((osv.get("database_specific") or {}).get("severity") or "unknown").lower()
                vulns.append((vid, sev, ingest_pypi._summary(adv)))
        unique = {i: (s, t) for i, s, t in vulns}
        findings.append({"package": f"{eco}:{name}@{version}", "advisories": [
            {"id": i, "severity": s, "summary": t[:160]} for i, (s, t) in unique.items()]})
    return findings


def hook_main() -> int:
    """Claude Code PreToolUse: JSON on stdin, exit 2 with the reason on stderr to block."""
    event = json.load(sys.stdin)
    command = (event.get("tool_input") or {}).get("command", "")
    try:
        findings = check(command)
    except Exception as exc:  # the guard must never wedge the agent; fail open and say so
        print(f"vexgraph guard could not check this install: {exc}", file=sys.stderr)
        return 0
    bad = [(f["package"], a) for f in findings for a in f["advisories"] if a["severity"] in BLOCK]
    if not bad:
        return 0
    lines = [f"{pkg}: {a['id']} ({a['severity']}) {a['summary']}" for pkg, a in bad[:8]]
    print("Blocked by vexgraph guard: this install adds known high or critical advisories.\n"
          + "\n".join(lines)
          + "\nPick a version without them (see the advisory for the fixed version), or ask the user to approve.",
          file=sys.stderr)
    return 2
