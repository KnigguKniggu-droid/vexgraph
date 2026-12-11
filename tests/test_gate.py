"""CI gate: fail on everything, or only on what is new since a baseline."""
from vexgraph import vex
from vexgraph.store import DEFAULT_STORE, Store


def test_gate_and_baseline():
    db = Store(DEFAULT_STORE, read_only=True)
    try:
        affected = vex.gate(db, "owasp-nodegoat", "affected")
        open_ = vex.gate(db, "owasp-nodegoat", "open")
        f = vex.funnel(db, "owasp-nodegoat")
    finally:
        db.close()
    assert len(affected) == f["affected"]
    cur = vex.current(db := Store(DEFAULT_STORE, read_only=True), "owasp-nodegoat")
    db.close()
    proposed_safe = sum(1 for d in cur.values() if vex.enforced(d)["status"] != d["status"])
    assert len(open_) == f["affected"] + f["open"] + f["under_investigation"] + proposed_safe
    assert vex.baseline_ids({"failing": open_}) == {x["vuln"] for x in open_}
    openvex = {"statements": [{"vulnerability": {"name": "A"}, "status": "affected"},
                              {"vulnerability": {"name": "B"}, "status": "not_affected"},
                              {"vulnerability": {"name": "C"}, "status": "under_investigation"}]}
    assert vex.baseline_ids(openvex) == {"A", "C"}


def test_unreviewed_agent_safe_call_is_not_enforced():
    """An agent's not_affected stays a proposal: CI and OpenVEX treat it as under_investigation
    until a person approves it; an approved one, a rule's or a person's own call counts as made."""
    base = {"status": "not_affected", "tier": "3", "review": "proposed", "impact_statement": "never called",
            "justification": "vulnerable_code_not_in_execute_path"}
    for review in (None, "proposed", "needs_rereview"):
        assert vex.enforced({**base, "review": review})["status"] == "under_investigation"
    assert vex.enforced({**base, "review": "approved"})["status"] == "not_affected"
    assert vex.enforced({**base, "tier": "1", "review": None})["status"] == "not_affected"
    assert vex.enforced({**base, "tier": "human", "review": None})["status"] == "not_affected"
    assert vex.enforced({**base, "status": "affected"})["status"] == "affected"
    db = Store(DEFAULT_STORE, read_only=True)
    try:
        doc = vex.openvex(db, "owasp-nodegoat")
        cur = vex.current(db, "owasp-nodegoat")
    finally:
        db.close()
    pending = {v for v, d in cur.items() if d["tier"] == "3" and d["status"] == "not_affected" and d["review"] != "approved"}
    by_id = {s["vulnerability"]["name"]: s for s in doc["statements"]}
    assert pending and all(by_id[v]["status"] == "under_investigation" for v in pending)


def test_check_lists_what_fails_and_rejects_a_bad_baseline(tmp_path, capsys):
    from vexgraph.__main__ import main
    assert main(["check", "owasp-nodegoat", "--fail-on", "open"]) == 1
    out = capsys.readouterr().out
    assert "FAIL  GHSA-hrpp-h998-j3pp  affected" in out and "awaiting review" in out
    assert out.strip().endswith("36 advisories fail --fail-on open")
    bad = tmp_path / "b.json"
    bad.write_text('"not a baseline"', encoding="utf-8")
    assert main(["check", "owasp-nodegoat", "--baseline", str(bad)]) == 2
    ids = tmp_path / "ids.json"
    ids.write_text('["GHSA-hrpp-h998-j3pp"]', encoding="utf-8")
    assert main(["check", "owasp-nodegoat", "--baseline", str(ids)]) == 0


def test_fixed_cannot_be_recorded_for_an_affected_version(tmp_path):
    """An agent must not route around review by calling an installed, affected version 'fixed'."""
    import shutil
    import pytest
    shutil.copytree(DEFAULT_STORE, tmp_path / "g")
    db = Store(str(tmp_path / "g"))
    try:
        with pytest.raises(ValueError, match="fixed"):
            vex.record(db, "owasp-nodegoat", "GHSA-hrpp-h998-j3pp",
                       {"status": "fixed", "impact_statement": "patched", "tier": 3, "review": "proposed"})
    finally:
        db.close()
    assert vex.enforced({"status": "fixed", "tier": "3", "review": "proposed", "impact_statement": ""})["status"] == "under_investigation"
