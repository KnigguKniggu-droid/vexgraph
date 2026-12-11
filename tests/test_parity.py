"""Native relate-db (data/graph) and Relate WASM (the Pages snapshot) must answer every UI preset the same.

Two runtimes, one graph: this is what lets the browser demo stand in for the CLI. Lists built by collect()
have no defined order, so they are compared as sets. Presets that ORDER BY and then LIMIT may break ties
differently, so for those the ordered sort-key values (every number in each row) must match instead.
"""
import json
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from vexgraph.store import DEFAULT_STORE, Store

ROOT = Path(__file__).resolve().parents[1]
PIDS = ("owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat")


def _presets():
    src = (ROOT / "web/app.js").read_text(encoding="utf-8")
    block = src[src.index("const EXAMPLES = ["):src.index("function renderExamples")]
    return dict(re.findall(r'\["([^"]+)", `([^`]+)`\]', block))


def _norm(x):
    if isinstance(x, float):
        return round(x, 4)
    if isinstance(x, list):
        items = [_norm(i) for i in x]
        return sorted(items, key=lambda i: json.dumps(i, sort_keys=True))
    if isinstance(x, dict):
        return {k: _norm(v) for k, v in sorted(x.items())}
    return x


def _numbers(row):
    return tuple(v for _, v in sorted(_norm(row).items()) if isinstance(v, (int, float)) and not isinstance(v, bool))


@pytest.fixture(scope="module")
def wasm_results():
    if not shutil.which("node") or not (ROOT / "docs/data/graph.json").exists():
        pytest.skip("node or the Pages snapshot is not available")
    out = subprocess.run(["node", "tests/parity_dump.mjs"], cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout)


def test_wasm_and_native_agree_on_every_preset(wasm_results):
    presets = _presets()
    assert len(wasm_results) == len(presets) * len(PIDS)
    db = Store(DEFAULT_STORE, read_only=True)
    try:
        for entry in wasm_results:
            query = presets[entry["name"]]
            native = db.run(query, {"pid": entry["pid"]})
            wasm = entry["rows"]
            where = f'{entry["pid"]} / {entry["name"]}'
            assert len(native) == len(wasm), where
            same = Counter(json.dumps(_norm(r), sort_keys=True) for r in native) == \
                Counter(json.dumps(_norm(r), sort_keys=True) for r in wasm)
            if not same:
                assert re.search(r"\bLIMIT\b", query), f"{where}: rows differ and no LIMIT explains it"
                assert [_numbers(r) for r in native] == [_numbers(r) for r in wasm], f"{where}: sort keys differ"
    finally:
        db.close()
