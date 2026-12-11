"""What the Cypher tab gets back from `vexgraph serve` for whole nodes and relationships."""
import importlib
import sys


def test_whole_nodes_come_back_as_json(monkeypatch):
    """`MATCH (v:Vuln) RETURN v` is the first thing anyone types in the Cypher tab. The node's embedding is a
    relate.Vector, which _plain did not convert inside node properties, so the server answered 500."""
    from fastapi.testclient import TestClient

    import vexgraph.store
    from vexgraph.store import ROOT

    real = vexgraph.store.Store
    monkeypatch.setattr(vexgraph.store, "Store", lambda *a, **k: real(str(ROOT / "data" / "graph"), read_only=True))
    sys.modules.pop("vexgraph.server", None)
    server = importlib.import_module("vexgraph.server")
    try:
        client = TestClient(server.app, base_url="http://127.0.0.1:8000")
        r = client.post("/api/cypher", json={"query": "MATCH (v:Vuln)-[a:AFFECTS]->(r) RETURN v, a, r LIMIT 2"})
        assert r.status_code == 200, r.text
        assert len(r.json()["rows"]) == 2 and isinstance(r.json()["rows"][0]["v"]["embedding"], list)
    finally:
        server.db.close()
        sys.modules.pop("vexgraph.server", None)
