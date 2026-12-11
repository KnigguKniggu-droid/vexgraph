"""Python: pinned requirements.txt -> Scan, using PyPI's JSON API.

PyPI's per-release JSON carries `requires_dist` (the dependency edges)
and `vulnerabilities` (from the OSV database), so one source gives us
both the tree and the advisories. Dependencies that the file does not pin
are resolved to the newest release that satisfies the specifier and are
marked `inferred`.
"""

from __future__ import annotations

import io
import re
import tarfile
import zipfile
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
MAX_ARCHIVE = 15_000_000


def _requires_txt(text: str) -> list[str]:
    """setuptools egg-info/requires.txt -> PEP 508 strings. Sections are
    [extra], [:marker] or [extra:marker]."""
    out, extra, marker = [], "", ""
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("["):
            extra, _, marker = line.strip("[]").partition(":")
            continue
        conds = [f"({marker})"] if marker else []
        if extra:
            conds.append(f'extra == "{extra}"')
        out.append(line + ("; " + " and ".join(conds) if conds else ""))
    return out


def _archive_requires(doc: dict) -> list[str]:
    """Old releases often have requires_dist = null in PyPI's JSON even though
    they declare dependencies. Read them from the smallest wheel or the sdist."""
    files = [f for f in doc.get("urls") or [] if f.get("size", 0) <= MAX_ARCHIVE]
    wheels = sorted((f for f in files if f["packagetype"] == "bdist_wheel"),
                    key=lambda f: ("none-any" not in f["filename"], f["size"]))
    sdists = [f for f in files if f["packagetype"] == "sdist"]
    pick = (wheels or sdists or [None])[0]
    if not pick:
        return []

    def compute():
        try:
            blob = http.get_bytes(pick["url"])
            if pick["filename"].endswith(".whl"):
                z = zipfile.ZipFile(io.BytesIO(blob))
                meta = next(n for n in z.namelist() if n.endswith(".dist-info/METADATA"))
                text = z.read(meta).decode(errors="replace")
                return [ln.split(":", 1)[1].strip() for ln in text.splitlines() if ln.startswith("Requires-Dist:")]
            t = tarfile.open(fileobj=io.BytesIO(blob))
            names = sorted((m for m in t.getmembers() if m.name.endswith(".egg-info/requires.txt")),
                           key=lambda m: m.name.count("/"))
            return _requires_txt(t.extractfile(names[0]).read().decode(errors="replace")) if names else []
        except Exception:  # an unreadable archive just means no edges, as before
            return []

    return http.cached("REQUIRES " + pick["url"], compute)


def parse_requirements(text: str) -> list[tuple[str, str | None, str, frozenset]]:
    """Returns (name, pinned version or None, raw spec, extras)."""
    out = []
    # pip-compile --generate-hashes writes `pkg==1.0 \` then indented `--hash=...` lines: join continuations
    # and drop per-requirement options, or every line fails to parse and the scan silently finds nothing.
    text = re.sub(r"\\\r?\n", " ", text.lstrip("\ufeff"))
    for raw in text.splitlines():
        line = re.split(r"\s--?[A-Za-z]", " " + raw.split(" #", 1)[0].split("\t#", 1)[0], maxsplit=1)[0].strip()
        if line.startswith("#"):
            continue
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
        out.append((canonicalize_name(req.name), pinned, str(req.specifier) or "*", frozenset(req.extras)))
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


def _queue_deps(queue, parent: str, doc: dict, extras: set[str], env: dict, pins: dict) -> None:
    """Queue the dependencies that apply to this platform for the given extras
    ("" is the base install), so `pyjwt[crypto]` pulls in cryptography."""
    reqs = doc["info"].get("requires_dist")
    if reqs is None:
        reqs = _archive_requires(doc)
    for dep in reqs:
        try:
            req = Requirement(dep)
        except InvalidRequirement:
            continue
        if req.marker is not None and not any(req.marker.evaluate({**env, "extra": e}) for e in extras):
            continue
        if req.marker is None and "" not in extras:
            continue  # base dependency, already queued with the base install
        dname = canonicalize_name(req.name)
        queue.append((parent, dname, str(req.specifier) or "*", pins.get(dname), req.specifier,
                      frozenset(req.extras)))


def scan_requirements(text: str, project_id: str, project_name: str, source: str) -> Scan:
    scan = Scan(project_id, project_name, ECO, source)
    top = parse_requirements(text)
    pins = {n: v for n, v, _, _ in top if v}
    env = default_environment()
    env["extra"] = ""

    queue: deque[tuple[str | None, str, str, str | None, object, frozenset]] = deque()
    for name, pinned, spec, extras in top:
        queue.append((None, name, spec, pinned, None, extras))
    expanded: dict[str, set[str]] = {}  # release -> extras whose dependencies are queued ("" = base)

    while queue and len(scan.releases) < MAX_NODES:
        parent, name, spec_text, version, spec_obj, extras = queue.popleft()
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
        wanted = {""} | set(extras)
        if rel.key in expanded:
            new_extras = wanted - expanded[rel.key]
            expanded[rel.key] |= new_extras
            if new_extras:
                _queue_deps(queue, rel.key, doc, new_extras, env, pins)
            continue
        expanded[rel.key] = wanted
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

        _queue_deps(queue, rel.key, doc, wanted, env, pins)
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
