"""Write paths, on a throwaway copy of the store."""

import shutil

import pytest

from faultline import vex
from faultline.store import DEFAULT_STORE, Store


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "graph"
    shutil.copytree(DEFAULT_STORE, path)
    s = Store(str(path))
    yield s
    s.close()


def _open_vuln(db, package):
    rows = db.run(
        """MATCH (:Project {id: 'owasp-pygoat'})-[:INCLUDES]->(r:Release {name: $p})<-[:AFFECTS]-(v:Vuln)
        RETURN v.id AS id, r.key AS release LIMIT 1""",
        {"p": package},
    )
    return rows[0]


def test_bad_evidence_fails_closed(db):
    v = _open_vuln(db, "pyyaml")
    d = vex.record(db, "owasp-pygoat", v["id"], {
        "status": "not_affected", "justification": "vulnerable_code_not_present",
        "impact_statement": "test", "evidence": [{"path": "does/not/exist.py", "line": 3}]})
    assert d["status"] == "under_investigation"


def test_simulated_upgrade_is_rolled_back(db):
    before = vex.funnel(db, "owasp-pygoat")
    r = vex.simulate_upgrade(db, "owasp-pygoat", "pyyaml", "6.0.1")
    assert r["cleared"] and r["rolled_back"]
    assert vex.funnel(db, "owasp-pygoat") == before


def test_decision_goes_stale_when_version_changes(db):
    v = _open_vuln(db, "pyyaml")
    vex.record(db, "owasp-pygoat", v["id"], {"status": "affected", "impact_statement": "x", "action_statement": "upgrade"})
    assert v["id"] in vex.current(db, "owasp-pygoat")
    db.run("""MATCH (p:Project {id: 'owasp-pygoat'})-[i:INCLUDES]->(r:Release {key: $k})
              MERGE (n:Release {key: 'pypi:pyyaml@6.0.1'}) SET n.name = 'pyyaml', n.version = '6.0.1'
              CREATE (p)-[:INCLUDES {dev: false, inferred: false}]->(n) DELETE i""", {"k": v["release"]})
    assert any(d["vuln"] == v["id"] for d in vex.stale(db, "owasp-pygoat"))
