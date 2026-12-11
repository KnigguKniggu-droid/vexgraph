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

import nodesemver
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet

from . import http, ingest_npm, ingest_pypi
from .model import Release, Scan

BLOCK = {"critical", "high"}
# (pattern for the command up to the verb, ecosystem, takes many packages or runs just one)
INSTALLERS = [
    (r"(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)", "npm", "many"),
    (r"(?:npx|bunx|(?:pnpm|yarn)\s+dlx)", "npm", "one"),
    (r"(?:pip3?|uv\s+pip|python3?\s+-m\s+pip|pipx)\s+install", "pypi", "many"),
    (r"(?:uv|poetry|pdm|rye)\s+add", "pypi", "many"),
    (r"(?:uvx|uv\s+tool\s+(?:run|install)|pipx\s+run)", "pypi", "one"),
]
_INSTALLERS = [(re.compile(r"^\s*(?:sudo\s+)?" + pat + r"\b"), eco, mode) for pat, eco, mode in INSTALLERS]
VALUE_FLAGS = {"-p", "--package", "--from", "--with", "-r", "--requirement", "-c", "--constraint", "--index-url", "-i",
               "--extra-index-url", "--registry", "--group", "-G", "--source"}
# Options that take a value, per ecosystem and mode: the value is not a package, and a boolean flag must not
# swallow the package after it (npm's -p is --parseable, so `npm i -p lodash@4.17.11` must still see lodash).
_VALUE_FLAGS = {
    ("pypi", "many"): VALUE_FLAGS | {"-t", "--target", "--prefix", "--root", "--src", "-f", "--find-links",
                                     "--trusted-host", "--cache-dir", "--log", "--python-version", "--platform",
                                     "--abi", "--implementation", "--progress-bar", "--report", "--config-settings",
                                     "--upgrade-strategy", "--only-binary", "--no-binary", "--proxy", "--cert",
                                     "--client-cert", "--timeout", "--retries", "--exists-action", "--python",
                                     "--default-index", "--index", "--optional", "--extra"},
    ("pypi", "one"): VALUE_FLAGS | {"--python", "--default-index", "--index"},
    ("npm", "many"): {"--registry", "--tag", "--omit", "--include", "--workspace", "-w", "--install-strategy",
                      "--cache", "--userconfig", "--before"},
    ("npm", "one"): {"-p", "--package", "-c", "--call", "--registry", "--cache"},
}


def _poetry_spec(c: str) -> str | None:
    """Poetry/uv `name@constraint` to PEP 440: ^1.11 -> >=1.11,<2; ~1.11 -> >=1.11,<1.12; 1.11.* and 1.11 as is."""
    c = c.strip()
    m = re.fullmatch(r"([\^~])\s*(\d+(?:\.\d+)*)", c)
    if not m:
        return c if re.fullmatch(r"\d+(?:\.\d+)*", c) else (c if c[:1] in "<>=!~" else ("==" + c if c else None))
    op, v = m.groups()
    parts = [int(x) for x in v.split(".")]
    if op == "^":
        i = next((k for k, x in enumerate(parts) if x), len(parts) - 1)
    else:
        i = 1 if len(parts) > 1 else 0
    upper = parts[:i + 1]
    upper[-1] += 1
    return f">={v},<{'.'.join(map(str, upper))}"


def _parse(eco: str, w: str) -> tuple[str, str, str | None] | None:
    """(eco, name, ver) where ver is an exact version, an npm dist-tag or range, a PEP 440 specifier
    (starts with an operator), or None for "whatever the installer picks", which is the latest."""
    if eco == "npm":
        if w.startswith((".", "/", "~")) or "://" in w or (("/" in w) and not w.startswith("@")):
            return None
        alias = re.fullmatch(r"(@?[^@\s]+)@npm:(.+)", w)  # npm i my-name@npm:real-pkg@1.2.3 installs real-pkg
        if alias:
            return _parse(eco, alias.group(2))
        name, _, ver = w.rpartition("@") if w.count("@") > (1 if w.startswith("@") else 0) else (w, "", "")
        if not name or ver.startswith(("git", "http", "file:", "link:", "workspace:")):
            return None
        return ("npm", name, ver.strip() or None)
    if w.endswith((".txt", ".toml", ".whl", ".tar.gz", ".zip")) or "://" in w or w.startswith((".", "/", "~")):
        return None
    poetry = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_.\-]*)(?:\[[^\]]*\])?@(?!\s*\w+\+?\w*://)(.+)", w)
    if poetry:  # poetry add django@^1.11, uv add flask@2.3.0
        name, spec = poetry.group(1), _poetry_spec(poetry.group(2))
    else:
        try:
            req = Requirement(w)  # extras, markers, spaces, ===, ==1.2.*, ranges
        except InvalidRequirement:
            return None
        if req.url:
            return None
        name, spec = req.name, str(req.specifier) or None
    if spec and re.fullmatch(r"\d+(?:\.\d+)*", spec):
        return ("pypi", name, spec)
    exact = re.fullmatch(r"===?\s*([\w.!+\-]+)", spec or "")
    return ("pypi", name, exact.group(1) if exact and "*" not in spec else spec)


WRAPPERS = {"sudo", "doas", "env", "time", "nohup", "command", "exec", "nice", "stdbuf"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
# options a package manager takes before its verb, with a value (npm --prefix web install x)
PRE_VALUE = {"npm": {"--prefix", "-C", "--workspace", "-w", "--userconfig"},
             "pnpm": {"-C", "--dir", "--filter", "-F"},
             "yarn": {"--cwd"}, "bun": {"--cwd", "-C"}}
INDEX_FLAGS = {"--index-url", "-i", "--extra-index-url", "--registry", "--default-index", "--index"}


def _split_unquoted(command: str) -> list[str]:
    out, cur, quote_ch, i = [], [], None, 0
    while i < len(command):
        ch = command[i]
        if quote_ch:
            if ch == "\\" and quote_ch == '"' and i + 1 < len(command):
                cur.append(command[i:i + 2])
                i += 2
                continue
            if ch == quote_ch:
                quote_ch = None
            cur.append(ch)
        elif ch in "'\"":
            quote_ch = ch
            cur.append(ch)
        elif ch in ";|&\n()`":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return [p for p in out if p.strip()]


def _segments(command: str, depth: int = 0) -> list[list[str]]:
    """Each simple command as words, with what an agent could put in front of an
    installer stripped: env assignments, sudo/env/time wrappers, `bash -c "..."`,
    paths and versioned names (/usr/bin/python3.12), and options before the verb."""
    out = []
    parts = re.split(r"&&|\|\||[;|&\n()`]|\$\(", command)
    # A quoted spec can hold the same characters (`"pkg==1.0; python_version>'3'"`, `"x@1 || 2"`):
    # splitting there breaks the quotes and the whole install used to be skipped. Also split outside quotes only.
    parts += [p for p in _split_unquoted(command) if p not in parts]
    for part in parts:
        try:
            words = shlex.split(part)
        except ValueError:
            continue
        while words:
            w = words[0]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w) or w in WRAPPERS:
                words = words[1:]
                while words and words[0].startswith("-") and w in WRAPPERS:  # sudo -E, env -i
                    words = words[1:]
                continue
            break
        if not words:
            continue
        tool = re.sub(r"(?:\.exe|\.cmd)$", "", words[0].rsplit("/", 1)[-1].lower())
        tool = re.sub(r"^(python|pip)[0-9.]*$", lambda m: m.group(1) + ("3" if m.group(1) == "pip" else ""), tool)
        if tool in SHELLS and depth < 3:
            for i, w in enumerate(words[1:], 1):
                if w.startswith("-") and "c" in w and i + 1 < len(words):
                    out += _segments(words[i + 1], depth + 1)
                    break
            continue
        words = [tool] + words[1:]
        if tool in PRE_VALUE:
            i = 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in PRE_VALUE[tool] else 1
            words = [tool] + words[i:]
            if tool == "yarn" and words[1:2] == ["global"]:
                words = [tool] + words[2:]
        out.append(words)
    return out


def _targets(command: str) -> list[tuple[str, str, str | None]]:
    """(ecosystem, name, version or None) for each package an install or run command names."""
    out = []
    for words in _segments(command):
        joined = " ".join(words)
        hit = next(((rx.match(joined), eco, mode) for rx, eco, mode in _INSTALLERS if rx.match(joined)), None)
        if not hit:
            continue
        m, eco, mode = hit
        rest = words[len(joined[:m.end()].split()):]  # keep quoted words whole: "django == 1.11" is one spec
        flags = _VALUE_FLAGS[(eco, mode)]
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
                skip = w in flags
                continue
            if mode == "one" and fetched:
                break
            t = _parse(eco, w)
            if t:
                out.append(t)
            if mode == "one":
                break
    return list(dict.fromkeys(out))


def alt_indexes(command: str) -> list[str]:
    """Package indexes other than PyPI and npm that an install command points at.
    An extra index lets a same-named public or private package win (dependency confusion)."""
    out = []
    for words in _segments(command):
        if not any(rx.match(" ".join(words)) for rx, _, _ in _INSTALLERS):
            continue
        for i, w in enumerate(words):
            flag, eq, val = w.partition("=")
            if flag in INDEX_FLAGS:
                url = val if eq else (words[i + 1] if i + 1 < len(words) else "")
                if url and not re.match(r"https://(pypi\.org/simple|registry\.npmjs\.org)/?$", url):
                    out.append(url)
    return out


def _npm_version(name: str, ver: str | None) -> str | None:
    """The version npm would install: exact, a dist-tag, or the highest one a range allows.
    None when the registry can't be asked; "" when it answered and nothing matches."""
    if ver and re.fullmatch(r"v?\d+\.\d+\.\d+[\w.\-+]*", ver):
        return ver.lstrip("v")
    if not ver or re.fullmatch(r"(?![vV]?\d)[A-Za-z][\w.\-]*", ver):  # a dist-tag (latest, next), not v4.16
        doc = http.get_json(f"https://registry.npmjs.org/{quote(name, safe='@')}/{ver or 'latest'}", use_cache=False)
        return (doc or {}).get("version")
    # A range (<4.17.12, ^4.0.0, 4, 1.x || 2.x): `npm install` takes the highest match, which may well be a
    # known-bad version. Asking the registry for the range itself 404s, which used to skip the check.
    doc = http.get_json(f"https://registry.npmjs.org/{quote(name, safe='@')}", use_cache=False)
    if not doc:
        return None
    try:
        return nodesemver.max_satisfying(list(doc.get("versions") or {}), ver, loose=True) or ""
    except Exception:
        return ""


def _pypi_version(name: str, ver: str | None) -> str | None:
    """The release pip would install for an exact pin or a PEP 440 specifier. None when PyPI can't be asked;
    "" when it answered and nothing matches."""
    if not ver or not ver[:1] in "<>=!~":
        return ver
    if not ingest_pypi._release_json(name, None):
        return None
    try:
        return ingest_pypi._best_version(name, SpecifierSet(ver)) or ""
    except InvalidSpecifier:
        return ""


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
        version = _npm_version(name, ver) if eco == "npm" else _pypi_version(name, ver)
        if version == "":  # the registry answered, but no release fits what was asked for
            findings.append({"package": f"{eco}:{name}@{ver}", "unresolved": True, "advisories": []})
            continue
        if eco == "npm":
            if not version:
                continue
            scan = Scan("guard", "guard", "npm", "guard")
            rel = Release("npm", name, version)
            scan.releases[rel.key] = rel
            ingest_npm.add_vulns(scan)
            vulns = [(v.id, v.severity, v.summary) for v in scan.vulns.values()]
        else:
            doc = ingest_pypi._release_json(name, version)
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
    alt = alt_indexes(command)
    unresolved = [f["package"] for f in findings if f.get("unresolved")]
    if (twins or alt or unresolved) and not bad:
        reason = "; ".join([f"{p} is one letter away from {t}, which this project already uses (possible typosquat)" for p, t in twins]
                           + [f"could not tell which version of {p} this installs, so it was not checked for "
                              "advisories" for p in unresolved]
                           + [f"installs from a non-default index {u}, where a package with the same name as a "
                              "real one can win (dependency confusion)" for u in alt])
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                 "permissionDecisionReason": f"vexgraph guard: {reason}."}}))
        return 0
    if not bad:
        return 0
    lines = [f"{pkg}: {a['id']} ({a['severity']}) {a['summary']}" for pkg, a in bad[:8]]
    print("Blocked by vexgraph guard: this install adds known high or critical advisories.\n"
          + "\n".join(lines)
          + "\nPick a version without them (see the advisory for the fixed version), or ask the user to approve.",
          file=sys.stderr)
    return 2
