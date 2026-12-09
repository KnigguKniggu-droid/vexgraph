"""Scan a project: a git URL, a local folder, or an uploaded lockfile."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from . import ingest_code, ingest_npm, ingest_pypi
from .loader import load
from .model import Scan
from .store import ROOT, Store

REPOS = ROOT / "data" / "repos"
LOCKFILES = [("package-lock.json", "npm"), ("requirements.txt", "pypi")]


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:48] or "project"


def detect(filename: str, text: str) -> str:
    name = filename.lower().rsplit("/", 1)[-1]
    if name.endswith(".json") or text.lstrip().startswith("{"):
        return "npm"
    if name.endswith(".txt") or "==" in text:
        return "pypi"
    raise ValueError("Unrecognised file: use a package-lock.json (v2/v3) or a pinned requirements.txt.")


def _deps_scan(text: str, eco: str, pid: str, name: str, source: str, maintainers: bool) -> Scan:
    if eco == "npm":
        scan = ingest_npm.parse_lock(text, pid, name, source)
        ingest_npm.add_vulns(scan)
        if maintainers:
            ingest_npm.add_maintainers(scan)
        return scan
    return ingest_pypi.scan_requirements(text, pid, name, source)


def scan_text(db: Store, text: str, filename: str, project_name: str, source: str,
              maintainers: bool = True) -> dict:
    """An uploaded lockfile on its own: dependencies and vulns, no source code."""
    eco = detect(filename, text)
    scan = _deps_scan(text, eco, slug(project_name), project_name, source, maintainers)
    return load(db, scan)


def clone(url: str) -> Path:
    m = re.match(r"https?://(github\.com|gitlab\.com|bitbucket\.org)/([^/]+)/([^/#?]+)", url.strip())
    if not m:
        raise ValueError("Expected a public repo URL like https://github.com/owner/repo")
    dest = REPOS / slug(f"{m.group(2)}-{m.group(3).removesuffix('.git')}")
    if not (dest / ".git").exists():
        REPOS.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "--quiet", "--depth", "1", url.strip(), str(dest)],
                       check=True, timeout=600)
    return dest


def scan_folder(db: Store, folder: str | Path, project_name: str | None = None, source: str | None = None,
                maintainers: bool = True) -> dict:
    """A whole project: lockfile at the root plus the app's own source code."""
    root = Path(folder)
    name = project_name or root.name
    for fname, eco in LOCKFILES:
        lock = root / fname
        if lock.exists():
            scan = _deps_scan(lock.read_text(), eco, slug(name), name, source or str(root), maintainers)
            scan.files = ingest_code.scan_source(str(root))
            scan.code_truncated = len(scan.files) >= ingest_code.MAX_FILES
            return load(db, scan)
    raise ValueError(f"No package-lock.json or requirements.txt at the root of {root}.")


def scan_url(db: Store, url: str, project_name: str | None = None, maintainers: bool = True) -> dict:
    path = clone(url)
    name = project_name or url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    return scan_folder(db, path, name, url, maintainers)
