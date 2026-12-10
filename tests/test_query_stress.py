"""Stress tests for the graph queries: answers checked against a plain-Python
walk of the same edges, plus edge cases the demo data barely touches (cycles,
diamonds, chains at the depth limit, releases shared across projects, odd
package names, bad versions)."""

import collections
import shutil

import pytest

from vexgraph import queries as Q, vex
from vexgraph.loader import load
from vexgraph.model import Release, Scan, Vuln
from vexgraph.store import DEFAULT_STORE, Store

PIDS = ("owasp-juice-shop", "owasp-nodegoat", "owasp-pygoat")


# --- ground truth from the committed store ------------------------------------

@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


@pytest.fixture(scope="module")
def truth(db):
    """Per project: child -> parents, the direct dependencies, and vuln -> releases."""
    up = collections.defaultdict(lambda: collections.defaultdict(set))
    direct = collections.defaultdict(set)
    for e in db.run("MATCH (a)-[d:DEPENDS_ON]->(b:Release) RETURN coalesce(a.key, a.id) AS a, labels(a)[0] AS la, b.key AS b, d.project AS p"):
        if e["la"] == "Project":
            direct[e["a"]].add(e["b"])
        else:
            up[e["p"]][e["b"]].add(e["a"])
    vulns = collections.defaultdict(lambda: collections.defaultdict(set))
    for r in db.run("MATCH (p:Project)-[:INCLUDES]->(r:Release)<-[:AFFECTS]-(v:Vuln) RETURN p.id AS p, v.id AS v, r.key AS r"):
        vulns[r["p"]][r["v"]].add(r["r"])
    names = {r["k"]: r["n"] for r in db.run("MATCH (r:Release) RETURN r.key AS k, r.name AS n")}
    return up, direct, vulns, names


def _bfs_up(up, start):
    dist, q = {start: 0}, collections.deque([start])
    while q:
        x = q.popleft()
        for y in up.get(x, ()):
            if y not in dist:
                dist[y] = dist[x] + 1
                q.append(y)
    return dist


@pytest.mark.parametrize("pid", PIDS)
def test_vuln_roots_match_a_plain_walk(db, truth, pid):
    up, direct, vulns, names = truth
    rows = Q.vulns(db, pid)
    assert {(r["id"], r["release"]) for r in rows} == {(v, r) for v, rs in vulns[pid].items() for r in rs}
    for row in rows:
        expect = {names[a] for a in _bfs_up(up[pid], row["release"]) if a in direct[pid]}
        assert expect, f"{row['release']} is installed but no chain reaches it"
        assert set(row["roots"]) == expect, row["id"]


@pytest.mark.parametrize("pid", PIDS)
def test_fix_plan_counts_match_a_plain_walk(db, truth, pid):
    up, direct, vulns, names = truth
    via = {v: {a for r in rs for a in _bfs_up(up[pid], r) if a in direct[pid]} for v, rs in vulns[pid].items()}
    total, exclusive = collections.Counter(), collections.Counter()
    for roots in via.values():
        for a in roots:
            total[a] += 1
            exclusive[a] += len(roots) == 1
    got = {f"{f['dependency']}@{f['version']}": (f["vulns"], f["exclusive"]) for f in Q.fix_plan(db, pid)}
    assert got == {a.split(":", 1)[1]: (total[a], exclusive[a]) for a in total}


@pytest.mark.parametrize("pid", PIDS)
def test_chains_are_real_simple_and_shortest_first(db, truth, pid):
    up, direct, vulns, _ = truth
    for vid in sorted(vulns[pid])[:40]:
        chains = Q.vuln_paths(db, pid, vid)["chains"]
        assert chains, vid
        for ch in chains:
            assert ch[0] == pid and ch[1] in direct[pid]
            assert all(a in up[pid].get(b, ()) for a, b in zip(ch[1:], ch[2:])), ch
            assert len(set(ch)) == len(ch), f"chain revisits a node: {ch}"
        best = min(_bfs_up(up[pid], r)[a] for r in vulns[pid][vid] for a in _bfs_up(up[pid], r) if a in direct[pid])
        assert len(chains[0]) == best + 2


def test_why_never_loops_through_a_dependency_cycle(db):
    # babel-traverse <-> babel-types is a real cycle in NodeGoat's lockfile.
    for pkg in ("babel-types", "babel-traverse", "es-abstract"):
        for ch in Q.why(db, "owasp-nodegoat", pkg)["chains"]:
            assert len(set(ch)) == len(ch), ch


@pytest.mark.parametrize("pid", PIDS)
def test_risk_graph_draws_every_vulnerable_release(db, truth, pid):
    _, _, vulns, _ = truth
    ids = {n["id"] for n in Q.risk_graph(db, pid)["nodes"]}
    assert {r for rs in vulns[pid].values() for r in rs} <= ids


# --- version logic --------------------------------------------------------------

@pytest.mark.parametrize("eco,version,rng,fixed,affected", [
    ("pypi", "5.1", "pyyaml < 5.2b1", ["5.2b1"], True),          # a beta fix is still above 5.1
    ("pypi", "5.2", "pyyaml < 5.2b1", ["5.2b1"], False),
    ("pypi", "4.2", "django < 3.2.25, 4.2.11, 5.0.3", ["3.2.25", "4.2.11", "5.0.3"], True),
    ("pypi", "4.2.11", "django < 3.2.25, 4.2.11, 5.0.3", ["3.2.25", "4.2.11", "5.0.3"], False),
    ("pypi", "5.0.0", "django < 3.2.25, 4.2.11, 5.0.3", ["3.2.25", "4.2.11", "5.0.3"], True),  # 5.0 line fixed in 5.0.3
    ("pypi", "4.1.0", "django < 3.2.25, 4.2.11, 5.0.3", ["3.2.25", "4.2.11", "5.0.3"], True),  # 4.1 line never fixed
    ("pypi", "5.1", "django < 3.2.25, 4.2.11, 5.0.3", ["3.2.25", "4.2.11", "5.0.3"], False),
    ("pypi", "4.2.0", "x < 4.2", ["4.2"], False),                  # 4.2 == 4.2.0
    ("npm", "6.0.5", "cross-spawn <6.0.7 || >=7.0.0 <7.1.0", [], True),
    ("npm", "6.0.7", "cross-spawn <6.0.7 || >=7.0.0 <7.1.0", [], False),
    ("npm", "7.0.3", "cross-spawn <6.0.7 || >=7.0.0 <7.1.0", [], True),
])
def test_still_affected(eco, version, rng, fixed, affected):
    assert vex._still_affected(eco, version, rng, fixed) is affected


def test_every_affects_edge_agrees_with_its_advisory_range(db):
    """The graph says the installed version is affected; the range check the
    upgrade simulator uses must agree, or what-if answers are wrong."""
    rows = db.run("""MATCH (v:Vuln)-[:AFFECTS]->(r:Release)
        RETURN r.ecosystem AS eco, r.key AS key, r.version AS version, v.id AS id, v.affected_range AS rng, v.fixed_in AS fixed""")
    bad = [(r["key"], r["id"]) for r in rows if not vex._still_affected(r["eco"], r["version"], r["rng"] or "", r["fixed"] or [])]
    assert not bad


@pytest.fixture(scope="module")
def scratch(tmp_path_factory):
    path = tmp_path_factory.mktemp("store") / "graph"
    shutil.copytree(DEFAULT_STORE, path, ignore=shutil.ignore_patterns(".relate.writer"))
    s = Store(str(path))
    yield s
    s.close()


@pytest.mark.parametrize("pid,pkg", [("owasp-pygoat", "pyyaml"), ("owasp-pygoat", "django"), ("owasp-nodegoat", "cross-spawn")])
def test_simulating_the_installed_version_clears_nothing(scratch, pid, pkg):
    installed = Q.why(scratch, pid, pkg)["chains"][0][-1].rsplit("@", 1)[1]
    r = vex.simulate_upgrade(scratch, pid, pkg, installed)
    assert r["cleared"] == [] and r["vulns_after"] == r["vulns_before"]


def test_simulate_django_minor_bump_does_not_overclaim(scratch):
    r = vex.simulate_upgrade(scratch, "owasp-pygoat", "django", "5.0.0")
    assert r["vulns_before"] - r["vulns_after"] == len(r["cleared"])
    assert "GHSA-vm8q-m57g-pff3" in r["still_affecting"]  # fixed on the 5.0 line only in 5.0.3


@pytest.mark.parametrize("version", ["", "  ", "banana", "1.0.0; DROP"])
def test_simulate_rejects_bad_versions(scratch, version):
    with pytest.raises(ValueError):
        vex.simulate_upgrade(scratch, "owasp-nodegoat", "express", version)


def test_upgrade_plan_targets_really_clear_their_advisories(db):
    adv = {r["id"]: r for r in db.run("MATCH (v:Vuln) RETURN v.id AS id, v.affected_range AS rng, v.fixed_in AS fixed")}
    for pid, eco in (("owasp-juice-shop", "npm"), ("owasp-nodegoat", "npm"), ("owasp-pygoat", "pypi")):
        for item in vex.upgrade_plan(db, pid, include_not_affected=True):
            if item["min_safe_version"]:
                for vid in item["clears"]:
                    a = adv[vid]
                    assert not vex._still_affected(eco, item["min_safe_version"], a["rng"] or "", a["fixed"] or []), (item, vid)


# --- synthetic graphs: cycles, diamonds, depth limit, shared releases ------------

def _scan(pid, edges, vulns, extra=(), rng=None):
    s = Scan(pid, pid, "npm", "test")
    names = {n for e in edges for n in e if n} | set(extra)
    for n in names:
        r = Release("npm", n, "1.0.0")
        s.releases[r.key] = r
    key = lambda n: f"npm:{n}@1.0.0"  # noqa: E731
    s.edges = {(None if a is None else key(a), key(b), "*") for a, b in edges}
    for vid, n in vulns:
        s.vulns[vid] = Vuln(vid, f"summary {vid}", severity="high", affected_range=f"{n} {rng or '<2.0.0'}", release_keys={key(n)})
    return s


@pytest.fixture(scope="module")
def syn(tmp_path_factory):
    s = Store(str(tmp_path_factory.mktemp("syn") / "graph"))
    x = [(None, "root"), ("root", "a"), ("root", "b"), ("a", "b"), ("b", "a"), ("a", "c"), ("b", "c"), ("c", "c")]
    x += [(None, "d0")] + [(f"d{i}", f"d{i + 1}") for i in range(14)]
    x += [("root", "we'ird\"pkg"), ("root", "@scope/pkg")]
    load(s, _scan("X", x, [("V-c", "c"), ("V-d12", "d12"), ("V-d13", "d13"), ("V-w", "we'ird\"pkg")]))
    load(s, _scan("Y", [(None, "root"), ("root", "far")], [("V-far", "far")], rng="<1.5.0"))
    load(s, _scan("Z", [(None, "root"), ("root", "m1"), ("m1", "m2"), ("m2", "far")], [("V-far", "far")], rng=">=1.0.0 <1.2.0"))
    yield s
    s.close()


def test_cycles_and_self_loops_give_simple_chains(syn):
    chains = Q.vuln_paths(syn, "X", "V-c")["chains"]
    assert sorted(chains[:2]) == [["X", "npm:root@1.0.0", "npm:a@1.0.0", "npm:c@1.0.0"],
                                  ["X", "npm:root@1.0.0", "npm:b@1.0.0", "npm:c@1.0.0"]]
    assert all(len(set(c)) == len(c) for c in chains)
    assert len(chains) == 4  # root-a-c, root-b-c, root-a-b-c, root-b-a-c


def test_blast_radius_does_not_count_the_package_itself(syn):
    rel = Q.dependents(syn, "X", "c")["releases"][0]
    assert rel["transitive_dependents"] == 3  # a, b, root; c's self-loop does not count


def test_depth_limit_is_the_same_everywhere(syn):
    rows = {r["id"]: r for r in Q.vulns(syn, "X")}
    assert rows["V-d12"]["roots"] == ["d0"]
    assert [len(c) for c in Q.vuln_paths(syn, "X", "V-d12")["chains"]] == [14]
    ids = {n["id"] for n in Q.risk_graph(syn, "X")["nodes"]}
    assert "npm:d12@1.0.0" in ids  # risk graph used to stop one hop short
    # Past MAX_DEPTH a release is reported, just without a chain.
    assert rows["V-d13"]["roots"] == []


def test_other_projects_edges_never_leak(syn):
    assert Q.why(syn, "Z", "far")["chains"] == [["Z", "npm:root@1.0.0", "npm:m1@1.0.0", "npm:m2@1.0.0", "npm:far@1.0.0"]]
    g = Q.risk_graph(syn, "Z")
    assert ("npm:root@1.0.0", "npm:far@1.0.0") not in {(e["source"], e["target"]) for e in g["edges"]}


def test_shared_advisory_keeps_every_projects_range(syn):
    rng = syn.run("MATCH (v:Vuln {id: 'V-far'}) RETURN v.affected_range AS r")[0]["r"]
    assert "<1.5.0" in rng and ">=1.0.0 <1.2.0" in rng


def test_odd_names_and_unknown_ids(syn):
    assert Q.why(syn, "X", "we'ird\"pkg")["chains"] == [["X", "npm:root@1.0.0", "npm:we'ird\"pkg@1.0.0"]]
    assert Q.dependents(syn, "X", "@SCOPE/PKG")["releases"][0]["direct_dependencies_affected"] == ["root"]
    assert Q.why(syn, "X", "nope")["chains"] == []
    assert Q.vulns(syn, "nope") == [] and Q.fix_plan(syn, "nope") == []
    with pytest.raises(KeyError):
        Q.vuln_paths(syn, "nope", "V-c")
    with pytest.raises(KeyError):
        Q.vuln_paths(syn, "X", "nope")
    with pytest.raises(KeyError):
        Q.overview(syn, "nope")
