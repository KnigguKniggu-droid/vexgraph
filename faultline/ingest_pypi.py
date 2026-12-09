"""Python: pinned requirements.txt -> Scan, using PyPI's JSON API.

PyPI's per-release JSON carries `requires_dist` (the dependency edges)
and `vulnerabilities` (from the OSV database), so one source gives us
both the tree and the advisories. Dependencies that the file does not pin
are resolved to the newest release that satisfies the specifier and are
marked `inferred`.
"""

from __future__ import annotations

import re
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from . import http
from .model import Release, Scan, Vuln

ECO = "pypi"
OSV_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/{}.json"
MAX_NODES = 600


def parse_requirements(text: str) -> list[tuple[str, str | None, str]]:
    """Returns (name, pinned version or None, raw spec)."""
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        pinned = None
        for s in req.specifier:
            if s.operator in ("==", "==="):
                pinned = s.version
        out.append((canonicalize_name(req.name), pinned, str(req.specifier) or "*"))
    return out


def _release_json(name: str, version: str | None):
    url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    return http.get_json(url)


def _best_version(name: str, spec) -> str | None:
    doc = _release_json(name, None)
    if not doc:
        return None
    candidates = []
    for v, files in doc.get("releases", {}).items():
        try:
            pv = Version(v)
        except InvalidVersion:
            continue
        if pv.is_prerelease or not files or all(f.get("yanked") for f in files):
            continue
        if spec is None or spec.contains(pv, prereleases=False):
            candidates.append(pv)
    return str(max(candidates)) if candidates else None


_SKIP = re.compile(r"^(researcher|credit|reported|discovered|prerequisites|severity|cve|cwe|affected|patch|workaround|"
                   r"reference|impact|summary|description|details|overview|vulnerability|poc|proof|fix|timeline)\b", re.I)


_BOILER = re.compile(r"^[\w.\- ]+ (is|are) an? .*(library|framework|package|tool|toolkit|implementation|module|client|server)\b", re.I)


def _summary(adv: dict) -> str:
    if adv.get("summary"):
        return adv["summary"][:300]
    for line in (adv.get("details") or "").splitlines():
        line = line.strip().lstrip("#*>-| ").replace("**", "").replace("`", "").strip()
        if len(line) < 30 or _SKIP.match(line) or len(set(line)) < 5 or line.endswith(":"):
            continue
        for sentence in re.split(r"(?<=[.!?])\s+", line):
            if len(sentence) > 25 and not _BOILER.match(sentence):
                return sentence[:220]
    return adv.get("id", "")


def _license(info: dict) -> str | None:
    lic = info.get("license_expression") or info.get("license") or ""
    if lic and len(lic) < 60:
        return lic.strip()
    for c in info.get("classifiers", []):
        if c.startswith("License ::"):
            return c.rsplit("::", 1)[-1].strip()
    return None


def scan_requirements(text: str, project_id: str, project_name: str, source: str) -> Scan:
    scan = Scan(project_id, project_name, ECO, source)
    top = parse_requirements(text)
    pins = {n: v for n, v, _ in top if v}
    env = default_environment()
    env["extra"] = ""

    queue: deque[tuple[str | None, str, str, str | None, object]] = deque()
    for name, pinned, spec in top:
        queue.append((None, name, spec, pinned, None))
    seen_release: set[str] = set()

    while queue and len(scan.releases) < MAX_NODES:
        parent, name, spec_text, version, spec_obj = queue.popleft()
        inferred = False
        if version is None:
            version = pins.get(name)
        if version is None:
            version = _best_version(name, spec_obj)
            inferred = True
        if version is None:
            continue
        doc = _release_json(name, version)
        if not doc:
            continue
        info = doc["info"]
        rel = Release(ECO, canonicalize_name(info["name"]), info["version"], _license(info), inferred=inferred)
        scan.edges.add((parent, rel.key, spec_text))
        if rel.key in seen_release:
            continue
        seen_release.add(rel.key)
        scan.releases[rel.key] = rel

        people = {p.strip() for f in ("author", "maintainer") for p in re.split(r",| and ", info.get(f) or "") if p.strip()}
        if people:
            scan.maintainers.setdefault(f"{ECO}:{rel.name}", sorted(people)[:5])

        for adv in doc.get("vulnerabilities") or []:
            if adv.get("withdrawn"):
                continue
            vid = next((a for a in adv.get("aliases", []) if a.startswith("GHSA-")), adv["id"])
            v = scan.vulns.get(vid)
            if v is None:
                v = Vuln(
                    id=vid,
                    summary=_summary(adv),
                    details=(adv.get("details") or "")[:2000],
                    aliases=[a for a in [adv["id"], *adv.get("aliases", [])] if a != vid],
                    url=adv.get("link") or "",
                    affected_range=f"{rel.name} < {', '.join(adv.get('fixed_in') or ['?'])}",
                    fixed_in=list(adv.get("fixed_in") or []),
                    source="PyPI / OSV",
                )
                scan.vulns[vid] = v
            v.release_keys.add(rel.key)

        for dep in info.get("requires_dist") or []:
            try:
                req = Requirement(dep)
            except InvalidRequirement:
                continue
            if req.marker is not None and not req.marker.evaluate(env):
                continue
            dname = canonicalize_name(req.name)
            queue.append((rel.key, dname, str(req.specifier) or "*", pins.get(dname), req.specifier))
    try:
        enrich_from_osv(scan)
    except Exception:  # enrichment is best-effort; the scan stands without it
        pass
    return scan


def enrich_from_osv(scan: Scan, workers: int = 16) -> None:
    """PyPI's JSON has no severity or CWE; the public OSV export does."""

    def fetch(v: Vuln):
        for vid in [v.id, *v.aliases]:
            doc = http.get_json(OSV_BUCKET.format(vid))
            if doc:
                return v, doc
        return v, None

    with ThreadPoolExecutor(workers) as ex:
        for v, doc in ex.map(fetch, list(scan.vulns.values())):
            if not doc:
                continue
            ds = doc.get("database_specific") or {}
            if ds.get("severity"):
                v.severity = ds["severity"].lower()
            v.cwes = list(ds.get("cwe_ids") or v.cwes)
            if not v.details:
                v.details = (doc.get("details") or "")[:2000]
            if doc.get("summary"):
                v.summary = doc["summary"][:300]
