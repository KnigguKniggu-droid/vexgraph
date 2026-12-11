"""Every Cypher block in the README and the agent skill runs read-only against the committed store,
so a schema change that breaks the documented queries fails here."""
import re
from pathlib import Path

import pytest

from vexgraph import queries as Q
from vexgraph.store import DEFAULT_STORE, Store

ROOT = Path(__file__).resolve().parents[1]
PARAMS = {"pid": "owasp-nodegoat", "vid": "GHSA-hrpp-h998-j3pp", "pkg": "qs"}
# The ledger query has nothing to find until a person rejects a decision that others lean on.
MAY_BE_EMPTY = ("INFORMED_BY", "review = 'proposed'", "NOT (p)-[:INCLUDES]->(r)")


def blocks(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    return [(rel, i, q.strip()) for i, q in enumerate(re.findall(r"```cypher\n(.*?)```", text, re.S))]


CASES = blocks("README.md") + blocks(".claude/skills/vexgraph/SKILL.md")


@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


def test_found_blocks():
    assert len(CASES) >= 7


@pytest.mark.parametrize("src,i,query", CASES, ids=[f"{c[0]}#{c[1]}" for c in CASES])
def test_doc_cypher_runs(db, src, i, query):
    params = {k: v for k, v in PARAMS.items() if f"${k}" in query}
    out = Q.read_cypher(db, query, params)
    if not any(m in query for m in MAY_BE_EMPTY):
        assert out["count"] >= 1, f"{src} block {i} returned no rows"
