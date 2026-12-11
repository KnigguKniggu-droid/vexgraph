"""p50/p95 for every Cypher preset in the UI on native relate-db, plus the what-if upgrade
(begin, re-match, rollback). `node bench/latency.mjs` does the same in Relate WASM."""
import re
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vexgraph import queries as Q, vex  # noqa: E402
from vexgraph.store import DEFAULT_STORE, Store  # noqa: E402

RUNS = 20
src = (Path(__file__).resolve().parents[1] / "web/app.js").read_text(encoding="utf-8")
block = src[src.index("const EXAMPLES = ["):src.index("function renderExamples")]
presets = re.findall(r'\["([^"]+)", `([^`]+)`\]', block)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


db = Store(DEFAULT_STORE, read_only=True)
times = []
for pid in ("owasp-nodegoat", "owasp-juice-shop", "owasp-pygoat"):
    for _, q in presets:
        Q.read_cypher(db, q, {"pid": pid})  # warm
        for _ in range(RUNS):
            t = time.perf_counter()
            Q.read_cypher(db, q, {"pid": pid})
            times.append((time.perf_counter() - t) * 1000)
db.close()
print(f"native presets: {len(presets)} queries x 3 projects x {RUNS} runs, "
      f"p50 {statistics.median(times):.1f} ms, p95 {pct(times, 95):.1f} ms, max {max(times):.1f} ms")

import shutil, tempfile  # noqa: E401,E402
tmp = Path(tempfile.mkdtemp()) / "graph"
shutil.copytree(DEFAULT_STORE, tmp)
w = Store(str(tmp))
sim = []
for _ in range(10):
    t = time.perf_counter()
    vex.simulate_upgrade(w, "owasp-nodegoat", "express", "4.21.2")
    sim.append((time.perf_counter() - t) * 1000)
w.close()
print(f"native what-if upgrade (express 4.21.2, rolled back): p50 {statistics.median(sim):.0f} ms")
