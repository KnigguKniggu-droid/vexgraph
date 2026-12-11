"""Install guard for coding agents: a Claude Code PreToolUse hook.

Before an agent runs `npm install x@1.2.3` or `pip install x==1.2.3`:
- a package name the registry has never heard of is blocked (exit 2). Models
  invent plausible package names, and attackers register them ("slopsquatting");
- a name one edit away from a package already in the graph (and not in it itself)
  asks the user first, since that is what a typosquat looks like;
- the exact versions are looked up in the advisory databases Vexgraph scans from,
  and known high or critical advisories block the command.
The reason goes back to the agent, which can pick a real name or a fixed version.

    vexgraph guard 'npm install lodash@4.17.11'      # try it by hand
    # .claude/settings.json: see README, "Guard a coding agent's installs"
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from urllib.parse import quote

from . import http, ingest_npm, ingest_pypi
from .model import Release, Scan

BLOCK = {"critical", "high"}
# (pattern for the command up to the verb, ecosystem, takes many packages or runs just one)
INSTALLERS = [
    (r"(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)", "npm", "many"),
    (r"(?:npx|bunx|(?:pnpm|yarn)\s+dlx)", "npm", "one"),
    (r"(?:pip3?|uv\s+pip|python3?\s+-m\s+pip|pipx)\s+install", "pypi", "many"),
    (r"(?:uv|poetry|pdm|rye)\s+add", "pypi", "many"),
    (r"uvx", "pypi", "one"),
]
_INSTALLERS = [(re.compile(r"^\s*(?:sudo\s+)?" + pat + r"\b"), eco, mode) for pat, eco, mode in INSTALLERS]
VALUE_FLAGS = {"-p", "--package", "--from", "--with", "-r", "--requirement", "-c", "--constraint", "--index-url", "-i",
               "--extra-index-url", "--registry", "--group", "-G", "--source"}


def _parse(eco: str, w: str) -> tuple[str, str, str | None] | None:
    if eco == "npm":
        if w.startswith((".", "/", "~")) or "://" in w or (("/" in w) and not w.startswith("@")):
            return None
        name, _, ver = w.rpartition("@") if w.count("@") > (1 if w.startswith("@") else 0) else (w, "", "")
        return ("npm", name, ver or None)
    m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.\-]*)(?:\[[^\]]*\])?(?:(?:==|@)([\w.]+)|\s*[<>!~=]=?[^\s]*)?$", w)
    return ("pypi", m.group(1), m.group(2)) if m and not w.endswith((".txt", ".toml", ".whl")) else None


def _targets(command: str) -> list[tuple[str, str, str | None]]:
    """(ecosystem, name, version or None) for each package an install or run command names."""
    out = []
    for part in re.split(r"&&|\|\||;|\|", command):
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        joined = " ".join(words)
        hit = next(((rx.match(joined), eco, mode) for rx, eco, mode in _INSTALLERS if rx.match(joined)), None)
        if not hit:
            continue
        m, eco, mode = hit
        rest = joined[m.end():].split()
        skip = False
        fetched = False  # npx -p pkg cmd: the positional is a command, not a package
        for w in rest:
            if skip:
                skip = False
                if w and not w.startswith("-") and mode == "one" and eco == "npm":
                    t = _parse(eco, w)  # npx -p pkg: the package to fetch
                    if t:
                        out.append(t)
                        fetched = True
                continue
            if w.startswith("-"):
                skip = w in VALUE_FLAGS
                continue
            if mode == "one" and fetched:
                break
            t = _parse(eco, w)
            if t:
                out.append(t)
            if mode == "one":
                break
    return out


def _npm_version(name: str, ver: str | None) -> str | None:
    if ver and re.fullmatch(r"\d+\.\d+\.\d+[\w.\-]*", ver):
        return ver
    doc = http.get_json(f"https://registry.npmjs.org/{name}/{ver or 'latest'}", use_cache=False)
    return (doc or {}).get("version")


def exists(eco: str, name: str) -> bool | None:
    """Does the registry know this package? None when it can't be told (offline, rate limit)."""
    url = (f"https://registry.npmjs.org/{quote(name, safe='@')}" if eco == "npm"
           else f"https://pypi.org/pypi/{quote(name)}/json")
    try:
        code = http._client.head(url).status_code if eco == "pypi" else http._client.get(url, headers={
            "Accept": "application/vnd.npm.install-v1+json"}).status_code
    except Exception:
        return None
    return True if code == 200 else False if code == 404 else None


def _near(a: str, b: str) -> bool:
    """Edit distance exactly 1 (one insert, delete, substitution or adjacent swap)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower()) if eco == "pypi" else name.lower()


def known_names(eco: str) -> set[str]:
    """Package names already in the graph: the 'popular' set a typo would sit next to."""
    try:
        from .store import DEFAULT_STORE, Store
        db = Store(DEFAULT_STORE, read_only=True)
        try:
            rows = db.run("MATCH (k:Package) WHERE k.ecosystem = $eco RETURN k.name AS name", {"eco": eco})
        finally:
            db.close()
        return {_norm(eco, r["name"]) for r in rows if r["name"]}
    except Exception:
        return set()


def lookalike(eco: str, name: str, names: set[str]) -> str | None:
    n = _norm(eco, name)
    if len(n) < 5 or n in names:
        return None
    return next((k for k in sorted(names) if len(k) >= 5 and _near(n, k)), None)


def check(command: str) -> list[dict]:
    findings = []
    names: dict[str, set[str]] = {}
    for eco, name, ver in _targets(command):
        found = exists(eco, name)
        if found is False:
            findings.append({"package": f"{eco}:{name}", "missing": True, "advisories": []})
            continue
        twin = lookalike(eco, name, names.setdefault(eco, known_names(eco)))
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
        findings.append({"package": f"{eco}:{name}@{version}", **({"lookalike_of": twin} if twin else {}), "advisories": [
            {"id": i, "severity": s, "summary": t[:160]} for i, (s, t) in unique.items()]})
    return findings


def hook_main() -> int:
    """Claude Code PreToolUse: JSON on stdin, exit 2 with the reason on stderr to block."""
    try:
        event = json.load(sys.stdin)
        command = (event.get("tool_input") or {}).get("command", "") or ""
    except (ValueError, AttributeError) as exc:  # not a hook event: fail open, like a lookup failure
        print(f"vexgraph guard: expected a Claude Code hook event on stdin ({exc})", file=sys.stderr)
        return 0
    try:
        findings = check(command)
    except Exception as exc:  # the guard must never wedge the agent; fail open and say so
        print(f"vexgraph guard could not check this install: {exc}", file=sys.stderr)
        return 0
    missing = [f["package"] for f in findings if f.get("missing")]
    if missing:
        print("Blocked by vexgraph guard: " + ", ".join(missing) + " does not exist on the registry. "
              "It may be a hallucinated name, which attackers register to catch agents (slopsquatting). "
              "Check the spelling or the project's docs for the real package name.", file=sys.stderr)
        return 2
    bad = [(f["package"], a) for f in findings for a in f["advisories"] if a["severity"] in BLOCK]
    twins = [(f["package"], f["lookalike_of"]) for f in findings if f.get("lookalike_of")]
    if twins and not bad:
        reason = "; ".join(f"{p} is one letter away from {t}, which this project already uses" for p, t in twins)
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                 "permissionDecisionReason": f"vexgraph guard: {reason}. Possible typosquat."}}))
        return 0
    if not bad:
        return 0
    lines = [f"{pkg}: {a['id']} ({a['severity']}) {a['summary']}" for pkg, a in bad[:8]]
    print("Blocked by vexgraph guard: this install adds known high or critical advisories.\n"
          + "\n".join(lines)
          + "\nPick a version without them (see the advisory for the fixed version), or ask the user to approve.",
          file=sys.stderr)
    return 2
