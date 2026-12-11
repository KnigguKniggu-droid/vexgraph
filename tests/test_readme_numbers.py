"""Every headline number in the README is recomputed from the committed store, so the README
can't drift from the data (a rescan that changes a count fails here until the README is updated)."""
import re
from pathlib import Path

import pytest

from vexgraph import vex
from vexgraph.store import DEFAULT_STORE, Store

README = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


def one(db, q):
    return db.run(q)[0]["n"]


def test_graph_size(db):
    assert f"{one(db, 'MATCH (n) RETURN count(n) AS n'):,} nodes" in README
    assert f"{one(db, 'MATCH ()-[r]->() RETURN count(r) AS n'):,} relationships" in README


def test_store_contents(db):
    line = next(l for l in README.splitlines() if l.startswith("- **Relate store:**"))
    assert f"{one(db, 'MATCH (p:Project) RETURN count(p) AS n')} projects" in line
    assert f"{one(db, 'MATCH (r:Release) RETURN count(r) AS n'):,} releases" in line
    assert f"{one(db, 'MATCH (v:Vuln) RETURN count(v) AS n')} advisories" in line
    assert f"{one(db, 'MATCH (f:SourceFile) RETURN count(f) AS n')} source files" in line
    assert f"all {one(db, 'MATCH (x:VexDecision) RETURN count(x) AS n')} decisions" in line


def test_headline_funnel(db):
    projects = [r["id"] for r in db.run("MATCH (p:Project) RETURN p.id AS id")]
    funnels = [vex.funnel(db, p) for p in projects]
    total, rules = sum(f["advisories"] for f in funnels), sum(f["tier1"] for f in funnels)
    assert f"Your scanner says {total} vulnerabilities" in README
    assert f"its rules close {rules} of the {total} with no AI" in README


def test_agent_cost(db):
    cost = sum(r["c"] for r in db.run("MATCH (a:AgentRun) RETURN a.cost_usd AS c"))
    assert f"${cost:.2f}" in README
    assert len(re.findall(re.escape(f"${cost:.2f}"), README)) >= 2  # headline and the cost line agree
