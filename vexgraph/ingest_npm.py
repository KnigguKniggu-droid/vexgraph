"""npm: package-lock.json (v2/v3) -> Scan."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import nodesemver

from . import http
from .model import Release, Scan, Vuln

ECO = "npm"
BULK = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"


def _name_of(path: str, entry: dict) -> str:
    return entry.get("name") or path.rsplit("node_modules/", 1)[-1]


def _resolve(path: str, dep: str, packages: dict) -> str | None:
    """Node's lookup: nearest node_modules/<dep> walking up from `path`."""
    base = path
    while True:
        cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
        if cand in packages:
            return cand
        if not base:
            return None
        idx = base.rfind("/node_modules/")
        base = base[:idx] if idx != -1 else ""


def _license(raw) -> str | None:
    """Old packages give a list of names or {type, url} objects instead of an SPDX string."""
    if raw is None or isinstance(raw, str):
        return raw
    items = raw if isinstance(raw, list) else [raw]
    names = [i.get("type", "") if isinstance(i, dict) else str(i) for i in items]
    return " OR ".join(n for n in names if n) or None


def parse_lock(text: str, project_id: str, project_name: str, source: str) -> Scan:
    try:
        lock = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError) as e:
        raise ValueError(f"This package-lock.json is not valid JSON ({str(e)[:80]}).") from None
    packages = lock.get("packages") if isinstance(lock, dict) else None
    if not packages or not isinstance(packages, dict):
        raise ValueError("Only package-lock.json v2/v3 (with a 'packages' map) is supported.")
    packages = {k: v for k, v in packages.items() if isinstance(v, dict)}
    scan = Scan(project_id, project_name, ECO, source)
    path_to_key: dict[str, str] = {}
    for path, entry in packages.items():
        if not path or entry.get("link") or "version" not in entry:
            continue
        rel = Release(ECO, _name_of(path, entry), entry["version"], _license(entry.get("license")), bool(entry.get("dev")))
        scan.releases.setdefault(rel.key, rel)
        path_to_key[path] = rel.key
    # Workspaces: node_modules/<member> is a link to the member's folder. Follow it, and
    # hang each member off the project, or its dependencies would have no chain to the app.
    for path, entry in packages.items():
        target = entry.get("resolved") if entry.get("link") else None
        if path and target in path_to_key:
            path_to_key[path] = path_to_key[target]
            if "node_modules/" not in target:
                scan.edges.add((None, path_to_key[target], "workspace"))

    for path, entry in packages.items():
        maps = ["dependencies", "optionalDependencies"] + (["devDependencies"] if path == "" else [])
        deps = {k: v for m in maps if isinstance(entry.get(m), dict) for k, v in entry[m].items()}
        src = None if path == "" else path_to_key.get(path)
        if path and src is None:
            continue
        for dep, spec in deps.items():
            target = _resolve(path, dep, packages)
            if target and target in path_to_key:
                scan.edges.add((src, path_to_key[target], spec))
    return scan


def add_vulns(scan: Scan) -> None:
    versions: dict[str, set[str]] = {}
    for r in scan.releases.values():
        versions.setdefault(r.name, set()).add(r.version)
    names = sorted(versions)
    for i in range(0, len(names), 200):
        chunk = {n: sorted(versions[n]) for n in names[i : i + 200]}
        result = http.post_json(BULK, chunk)
        for name, advisories in result.items():
            for adv in advisories:
                rng = adv.get("vulnerable_versions", "")
                hit = [v for v in versions.get(name, ()) if _satisfies(v, rng)]
                if not hit:
                    continue
                vid = adv["url"].rsplit("/", 1)[-1] if adv.get("url") else f"NPM-{adv['id']}"
                v = scan.vulns.get(vid)
                if v is None:
                    score = (adv.get("cvss") or {}).get("score") or None
                    v = Vuln(
                        id=vid,
                        summary=adv.get("title", ""),
                        severity=adv.get("severity", "unknown"),
                        score=score,
                        url=adv.get("url", ""),
                        affected_range=f"{name} {rng}",
                        cwes=list(adv.get("cwe") or []),
                        source="npm advisory database",
                    )
                    scan.vulns[vid] = v
                elif rng and rng not in v.affected_range:
                    # npm splits one GHSA into several advisories, one per release line
                    v.affected_range += f" || {rng}"
                for ver in hit:
                    v.release_keys.add(f"{ECO}:{name}@{ver}")


def _satisfies(version: str, rng: str) -> bool:
    try:
        return bool(nodesemver.satisfies(version, rng, loose=True))
    except Exception:
        return False


def add_maintainers(scan: Scan, workers: int = 16) -> None:
    pkgs = {(r.name, r.version) for r in scan.releases.values()}
    latest: dict[str, str] = {}
    for name, ver in pkgs:  # one lookup per package name is enough
        latest.setdefault(name, ver)

    def fetch(item):
        name, ver = item
        doc = http.get_json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/{ver}")
        if not doc:
            return name, []
        return name, sorted({m.get("name") for m in doc.get("maintainers", []) if m.get("name")})

    with ThreadPoolExecutor(workers) as ex:
        for name, people in ex.map(fetch, latest.items()):
            if people:
                scan.maintainers[f"{ECO}:{name}"] = people
