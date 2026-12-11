"""Issue #52: `vexgraph mcp` used to open the committed store writable, so record_vex_decision wrote into
data/graph. It is read-only unless started with --write (or VEXGRAPH_MCP_WRITE=1). Each case runs in a child
process on a copy of the store, because importing the MCP server opens the store for the process's life."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHILD = r'''
import json, sys
from vexgraph import mcp_server as m
count = lambda: m.db.run("MATCH (d:VexDecision) RETURN count(d) AS n")[0]["n"]
if sys.argv[1] == "enable":
    m.enable_writes()
if sys.argv[1] == "cli":
    seen = []
    m.main = lambda write=False: seen.append(write)
    from vexgraph.__main__ import main
    main(["mcp", "--write"]); main(["mcp"])
    print(json.dumps({"cli": seen})); sys.exit(0)
before = count()
said = m.record_vex_decision("owasp-nodegoat", "GHSA-hrpp-h998-j3pp", "under_investigation", "test")
sim = json.loads(m.simulate_upgrade("owasp-pygoat", "pyyaml", "6.0.1"))
print(json.dumps({"read_only": m.db.read_only, "said": said[:60], "added": count() - before,
                  "cleared": len(sim["cleared"])}))
m.db.close()
'''


def _child(tmp_path, mode, env_extra=None):
    store = tmp_path / "g"
    if not store.exists():
        shutil.copytree(ROOT / "data" / "graph", store)
    env = {**os.environ, "VEXGRAPH_STORE": str(store), **(env_extra or {})}
    if not env_extra:
        env.pop("VEXGRAPH_MCP_WRITE", None)
    out = subprocess.run([sys.executable, "-c", CHILD, mode], capture_output=True, text=True, timeout=180, env=env)
    assert out.returncode == 0, out.stderr
    import json
    return json.loads(out.stdout.strip().splitlines()[-1])


def _files(store):
    return {p.relative_to(store): p.read_bytes() for p in sorted(store.rglob("*")) if p.is_file()}


def test_read_only_by_default_and_recording_says_how_to_turn_it_on(tmp_path):
    shutil.copytree(ROOT / "data" / "graph", tmp_path / "g")
    before = _files(tmp_path / "g")
    got = _child(tmp_path, "default")
    assert got["read_only"] is True and got["added"] == 0
    assert got["said"].startswith("error: recording is off") and got["cleared"] == 3  # what-if still works
    assert _files(tmp_path / "g") == before  # the what-if rolled back: the store is byte-identical


def test_write_flag_or_env_turns_recording_on(tmp_path):
    got = _child(tmp_path, "default", {"VEXGRAPH_MCP_WRITE": "1"})
    assert got["read_only"] is False and got["added"] == 1 and got["said"].startswith("{")
    got = _child(tmp_path, "enable")
    assert got["read_only"] is False and got["added"] == 1


def test_cli_passes_the_write_flag(tmp_path):
    assert _child(tmp_path, "cli") == {"cli": [True, False]}
