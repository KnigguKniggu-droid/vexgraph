"""The human review loop: `vexgraph review` and the re-triage targets it unlocks, on a throwaway copy."""
import shutil

import pytest

from vexgraph import vex
from vexgraph.__main__ import review_loop
from vexgraph.store import DEFAULT_STORE, Store


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "graph"
    shutil.copytree(DEFAULT_STORE, path)
    s = Store(str(path))
    yield s
    s.close()


def scripted(*answers):
    it = iter(answers)
    return lambda prompt="": next(it)


def test_review_walks_every_proposal_and_records_verdicts(db):
    pending = vex.pending_reviews(db)
    assert len(pending) >= 1
    out = []
    # approve the first, reject the second (an empty reason is asked again), then quit
    review_loop(db, None, ask=scripted("a", "", "r", "", "the import is only in a test file", "q"), say=out.append)
    text = "\n".join(out)
    assert "1 approved, 1 rejected." in text
    assert "agent (" in text and "why:" in text
    left = {d["id"] for d in vex.pending_reviews(db)}
    assert pending[0]["id"] not in left and pending[1]["id"] not in left
    r = db.run("MATCH (x:VexDecision {id: $id}) RETURN x.review AS r, x.review_reason AS why", {"id": pending[1]["id"]})[0]
    assert r == {"r": "rejected", "why": "the import is only in a test file"}


def test_relearn_targets_follow_reviews(db):
    pid = "owasp-pygoat"
    assert vex.relearn_targets(db, pid) == []  # nothing reviewed yet
    d = next(d for d in vex.pending_reviews(db, pid))
    vex.review(db, d["id"], "rejected", "wrong")
    targets = vex.relearn_targets(db, pid, k=3)
    assert 1 <= len(targets) <= 3
    assert targets[0]["vuln"] == d["vuln"]  # the rejection reopened it, so it is redone first
    live = vex.current(db, pid)
    for t in targets:
        assert t["review"] == "rejected"
        assert t["vuln"] not in live or live[t["vuln"]]["tier"] == "2"


def test_audit_pass_is_evidence_not_a_sign_off():
    """The committed store holds an independent Claude audit of every proposal. It must stay a
    note for the human reviewer: nothing it agrees with is approved, enforced or exported as safe."""
    from vexgraph.store import DEFAULT_STORE, Store
    db = Store(DEFAULT_STORE, read_only=True)
    try:
        pending = vex.pending_reviews(db)
        audited = [d for d in pending if d.get("audit")]
        assert audited and all("not a person" in d["audit_by"] for d in audited)
        for d in audited:
            assert d["review"] in vex.UNREVIEWED
            if d["status"] == "not_affected":
                assert vex.enforced(d)["status"] == "under_investigation"
    finally:
        db.close()
