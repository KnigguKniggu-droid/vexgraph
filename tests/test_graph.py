"""Runs against the committed Relate store in data/graph (read-only)."""

import pytest

from vexgraph import queries as Q, vex
from vexgraph.store import DEFAULT_STORE, Store


@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


def test_three_demo_projects(db):
    ids = {p["id"] for p in Q.projects(db)}
    assert {"owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat"} <= ids


def test_funnel_adds_up(db):
    for pid in ("owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat"):
        f = vex.funnel(db, pid)
        decided = f["tier1"] + f["tier2"] + f["agent"] + f["human"]
        assert decided + f["open"] == f["advisories"]
        assert f["affected"] + f["not_affected"] + f["under_investigation"] == decided


def test_writes_are_refused(db):
    with pytest.raises(PermissionError):
        Q.read_cypher(db, "MATCH (n) DETACH DELETE n")


def test_chain_starts_at_project_and_ends_at_vulnerable_release(db):
    v = next(r for r in Q.vulns(db, "owasp-pygoat") if r["package"] == "pyyaml")
    d = Q.vuln_paths(db, "owasp-pygoat", v["id"])
    assert d["chains"] and d["chains"][0][0] == "owasp-pygoat"
    assert d["chains"][0][-1] == v["release"]


def test_pyyaml_load_is_found_in_pygoat_source(db):
    hits = Q.find_usages(db, "owasp-pygoat", "yaml.load")
    assert any(h["hits"] for h in hits)


def test_rules_never_mark_imported_packages_unreachable(db):
    reach = Q.reachability(db, "owasp-juice-shop")
    for vid, d in vex.current(db, "owasp-juice-shop").items():
        if d["tier"] == "1" and "development dependency" not in (d["impact_statement"] or ""):
            assert reach[vid]["level"] in ("unreferenced", "test-only"), vid


def test_benchmark_rules_never_silently_wrong(db):
    """The README's benchmark claim: on the hand-labelled set, the rules clear
    noise without clearing a single advisory that really affects the app."""
    import json
    from pathlib import Path
    cases = json.loads((Path(__file__).parent.parent / "bench" / "labels.json").read_text(encoding="utf-8"))["cases"]
    cur = {pid: vex.current(db, pid) for pid in {c["project"] for c in cases}}
    cleared = [c for c in cases if (cur[c["project"]].get(c["vuln"]) or {}).get("status") == "not_affected"]
    assert not [c for c in cleared if c["truth"] == "affected"]
    assert len(cleared) >= 9


def test_agent_can_read_files_without_package_imports():
    # app/routes/index.js only requires local files, but it wires every route.
    from vexgraph import queries as Q
    db = Store(str(DEFAULT_STORE), read_only=True)
    r = Q.read_source(db, "owasp-nodegoat", "app/routes/index.js", 1, 3)
    assert "SessionHandler" in r["lines"]
