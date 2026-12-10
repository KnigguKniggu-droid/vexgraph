"""Write paths, on a throwaway copy of the store."""

import shutil

import pytest

from vexgraph import vex
from vexgraph.store import DEFAULT_STORE, Store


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


def _proposal(db, status="not_affected"):
    v = _open_vuln(db, "pyyaml")
    vex.record(db, "owasp-pygoat", v["id"], {
        "status": status, "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "agent says no",
        "action_statement": "upgrade", "tier": 3, "author": "agent:test", "review": "proposed",
        "evidence": [{"path": "dockerized_labs/a9_uckv_lab/app.py", "line": 62}]})
    d = vex.decisions(db, "owasp-pygoat", v["id"])[0]
    return v["id"], d


def test_rejected_proposal_reopens_the_advisory(db):
    vid, d = _proposal(db)
    assert vex.current(db, "owasp-pygoat")[vid]["review"] == "proposed"
    assert vex.funnel(db, "owasp-pygoat")["awaiting_review"] >= 1
    with pytest.raises(ValueError):
        vex.review(db, d["id"], "rejected", "  ")  # a rejection must say why
    vex.review(db, d["id"], "rejected", "yaml.load with yaml.Loader on an upload is reachable")
    assert vid not in vex.current(db, "owasp-pygoat")
    prior = vex.prior_decisions(db, vid)
    assert prior[0]["same_advisory"] and prior[0]["review"] == "rejected"


def test_sustained_objection_refutes_and_bad_citation_does_not(db):
    vid, d = _proposal(db)
    r = vex.argue(db, "owasp-pygoat", d["id"], "skeptic", "made up", True, "nope.py", 4)
    assert not r["sustained"] and vid in vex.current(db, "owasp-pygoat")
    vex.argue(db, "owasp-pygoat", d["id"], "skeptic", "load() on the uploaded file", True,
              "dockerized_labs/a9_uckv_lab/app.py", 62)
    assert vid not in vex.current(db, "owasp-pygoat")
    args = vex.decisions(db, "owasp-pygoat", vid)[0]["arguments"]
    assert any(a["sustained"] and a["path"] == "dockerized_labs/a9_uckv_lab/app.py" for a in args)


def test_verify_counts_citations(db):
    _proposal(db)
    r = vex.verify(db, "owasp-pygoat")
    assert r["citations"] >= 1 and r["verified"] == r["citations"] and not r["failed"]


def test_fix_version_picks_the_release_line_of_the_installed_version():
    assert vex._fix_version("qs <6.2.4 || >=6.5.0 <6.5.3", [], "6.5.2") == "6.5.3"
    assert vex._fix_version("qs <6.2.4 || >=6.5.0 <6.5.3", [], "6.1.0") == "6.2.4"
    assert vex._fix_version("x <=1.2.3", [], "1.0.0") is None
    assert vex._fix_version("", ["2.0", "1.5"], "1.0") == "1.5"


def test_cost_estimate_uses_model_prices():
    from vexgraph import agent
    u = {"input_tokens": 1_000_000, "output_tokens": 100_000, "cache_read_input_tokens": 2_000_000,
         "cache_creation_input_tokens": 0}
    assert agent.cost_usd(u, "claude-opus-5-5") == 4.0 + 2.0 + 0.4
    assert agent.cost_usd(u, "unknown-model") is None


def test_decision_records_what_informed_it(db):
    v = _open_vuln(db, "pyyaml")
    prior = vex.prior_decisions(db, v["id"])
    assert prior and all(p["decision"] for p in prior)
    d = vex.record(db, "owasp-pygoat", v["id"], {
        "status": "under_investigation", "impact_statement": "test", "tier": 3,
        "informed_by": [{"decision": p["decision"], "score": p["score"]} for p in prior[:2]]})
    n = db.run("MATCH (:VexDecision {id: $id})-[i:INFORMED_BY]->(:VexDecision) RETURN count(i) AS n", {"id": d["id"]})
    assert n[0]["n"] == 2


def test_rejection_taints_decisions_that_leaned_on_it(db):
    v = _open_vuln(db, "pyyaml")
    base = vex.record(db, "owasp-pygoat", v["id"], {"status": "not_affected", "impact_statement": "first",
                                                     "justification": "vulnerable_code_not_present", "tier": 3})
    mid = vex.record(db, "owasp-pygoat", v["id"], {"status": "not_affected", "impact_statement": "second", "tier": 3,
                                                    "justification": "vulnerable_code_not_present",
                                                    "informed_by": [{"decision": base["id"], "score": 0.9}]})
    top = vex.record(db, "owasp-pygoat", v["id"], {"status": "under_investigation", "impact_statement": "third", "tier": 3,
                                                    "informed_by": [{"decision": mid["id"], "score": 0.8}]})
    r = vex.review(db, base["id"], "rejected", "the call site is reachable")
    assert r["tainted"] == sorted([mid["id"], top["id"]])
    rows = db.run("MATCH (x:VexDecision) WHERE x.id IN $ids RETURN x.review AS r, x.review_reason AS why",
                  {"ids": [mid["id"], top["id"]]})
    assert {x["r"] for x in rows} == {"needs_rereview"} and all(base["id"] in x["why"] for x in rows)
    assert vex.review(db, mid["id"], "approved", "")["review"] == "approved"  # a person can clear it again
