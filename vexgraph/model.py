"""The scan result every ingester produces, before it is written to Relate."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


def release_key(eco: str, name: str, version: str) -> str:
    return f"{eco}:{name}@{version}"


@dataclass
class Release:
    ecosystem: str
    name: str
    version: str
    license: str | None = None
    dev: bool = False
    inferred: bool = False  # version picked by us, not pinned in the lockfile

    @property
    def key(self) -> str:
        return release_key(self.ecosystem, self.name, self.version)


@dataclass
class Vuln:
    id: str
    summary: str
    details: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: str = "unknown"
    score: float | None = None
    url: str = ""
    affected_range: str = ""
    fixed_in: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    source: str = ""
    release_keys: set[str] = field(default_factory=set)


@dataclass
class Scan:
    project_id: str
    project_name: str
    ecosystem: str
    source: str
    releases: dict[str, Release] = field(default_factory=dict)
    # (from, to, spec); from is None for the project itself
    edges: set[tuple[str | None, str, str]] = field(default_factory=set)
    vulns: dict[str, Vuln] = field(default_factory=dict)
    maintainers: dict[str, list[str]] = field(default_factory=dict)  # package key -> names
    files: list[Any] = field(default_factory=list)  # ingest_code.SourceFile
    code_truncated: bool = False  # hit the file cap: absence of an import proves nothing
