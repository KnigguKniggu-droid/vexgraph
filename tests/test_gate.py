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
    assert len(open_) == f["affected"] + f["open"] + f["under_investigation"]
    assert vex.baseline_ids({"failing": open_}) == {x["vuln"] for x in open_}
    openvex = {"statements": [{"vulnerability": {"name": "A"}, "status": "affected"},
                              {"vulnerability": {"name": "B"}, "status": "not_affected"},
                              {"vulnerability": {"name": "C"}, "status": "under_investigation"}]}
    assert vex.baseline_ids(openvex) == {"A", "C"}
