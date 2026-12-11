"""`vexgraph sarif`: every project's export validates against the official SARIF 2.1.0 JSON schema
(vendored from github.com/oasis-tcs/sarif-spec in tests/data, see SOURCE.txt), alerts sit on real
import lines, VEX dismissals travel as suppressions, and the output is stable run to run."""
import json
from pathlib import Path

import jsonschema
import pytest

from vexgraph import vex
from vexgraph.sarif import safe_url, sarif
from vexgraph.store import DEFAULT_STORE, Store

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
PIDS = ["owasp-juice-shop", "owasp-nodegoat", "owasp-pygoat"]


@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


@pytest.fixture(scope="module")
def docs(db):
    return {pid: sarif(db, pid) for pid in PIDS}


def _results(doc):
    return doc["runs"][0]["results"]


def _line(db, pid, path, n):
    text = db.run("MATCH (:Project {id: $pid})-[:HAS_FILE]->(f:SourceFile {path: $path}) RETURN f.text AS t",
                  {"pid": pid, "path": path})[0]["t"]
    return text.splitlines()[n - 1]


@pytest.mark.parametrize("pid", PIDS)
def test_sarif_matches_official_schema(docs, pid):
    doc = json.loads(json.dumps(docs[pid]))
    errors = list(jsonschema.Draft4Validator(SCHEMA).iter_errors(doc))
    assert not errors, [f"{list(e.path)}: {e.message}" for e in errors[:5]]
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Vexgraph" and run["results"]


@pytest.mark.parametrize("pid", PIDS)
def test_one_alert_per_advisory_and_levels_match_the_gate(db, docs, pid):
    """Nothing silently disappears: every advisory is a rule and a result, and exactly what
    `vexgraph check --fail-on open` fails is unsuppressed (affected = error, the rest warning)."""
    res = _results(docs[pid])
    assert len(docs[pid]["runs"][0]["tool"]["driver"]["rules"]) == len(res) == vex.funnel(db, pid)["advisories"]
    failing = {x["vuln"]: x["status"] for x in vex.gate(db, pid, "open")}
    live = {r["ruleId"]: r for r in res if not r.get("suppressions")}
    assert set(live) == set(failing)
    for vid, r in live.items():
        assert r["level"] == ("error" if failing[vid] == "affected" else "warning")
    lockfile = docs[pid]["runs"][0]["properties"]["lockfile"]
    for r in res:  # every source anchor is a real line of a stored file
        loc = r["locations"][0]["physicalLocation"]
        if loc["artifactLocation"]["uri"] != lockfile:
            assert _line(db, pid, loc["artifactLocation"]["uri"], loc["region"]["startLine"]).strip()


def test_qs_alert_sits_on_the_express_import(db, docs):
    """Receipts: NodeGoat's qs advisory arrives through express, so the alert is on the line that
    imports express, and the stored source at that line really is that import."""
    r = next(r for r in _results(docs["owasp-nodegoat"]) if r["ruleId"] == "GHSA-hrpp-h998-j3pp")
    assert r["level"] in ("error", "warning") and not r.get("suppressions")
    loc = r["locations"][0]["physicalLocation"]
    path, line = loc["artifactLocation"]["uri"], loc["region"]["startLine"]
    src = _line(db, "owasp-nodegoat", path, line)
    assert "express" in src and ("require" in src or "import" in src), src
    assert r["properties"]["anchor"]["package"] == "express"
    assert r["properties"]["chain"][-1].startswith("npm:qs@") and "npm:express@" in r["properties"]["chain"][1]
    assert f"{path}:{line}" in r["message"]["text"] and "affected" in r["message"]["text"]
    rule = docs["owasp-nodegoat"]["runs"][0]["tool"]["driver"]["rules"][r["ruleIndex"]]
    assert rule["id"] == r["ruleId"] and rule["properties"]["security-severity"] == "7.5"
    assert "security" in rule["properties"]["tags"]


@pytest.mark.parametrize("pid", PIDS)
def test_not_affected_is_suppressed_with_its_reason_but_proposals_are_not(db, docs, pid):
    by_id = {r["ruleId"]: r for r in _results(docs[pid])}
    for vid, d in vex.current(db, pid).items():
        e = vex.enforced(d)
        r = by_id[vid]
        if e["status"] == "not_affected":
            (s,) = r["suppressions"]
            assert s["kind"] == "external" and r["level"] == "note"
            assert e["justification"] in s["justification"] and e["impact_statement"] in s["justification"]
        else:  # an agent's unreviewed not_affected stays a live warning, as in `vexgraph check`
            assert not r.get("suppressions")
    assert any(r.get("suppressions") for r in by_id.values())


def test_fingerprints_stable_across_runs(db, docs):
    for pid in PIDS:
        again = sarif(db, pid)
        assert json.dumps(again, sort_keys=True) == json.dumps(docs[pid], sort_keys=True)
        fps = [r["partialFingerprints"]["primaryLocationLineHash"] for r in _results(again)]
        assert len(set(fps)) == len(fps)


def test_help_uri_is_only_http(docs):
    uris = [rule.get("helpUri") for d in docs.values() for rule in d["runs"][0]["tool"]["driver"]["rules"]]
    assert any(uris) and all(u.startswith(("https://", "http://")) for u in uris if u is not None)
    for bad in ("javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "//evil.example", "", None, 7):
        assert safe_url(bad) is None
    assert safe_url("https://github.com/advisories/GHSA-hrpp-h998-j3pp")


def test_cli_writes_the_file_and_fail_on(tmp_path, capsys):
    from vexgraph.__main__ import main
    out = tmp_path / "ng.sarif"
    assert main(["sarif", "owasp-nodegoat", "-o", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert main(["sarif", "owasp-nodegoat", "-o", str(out), "--fail-on", "affected"]) == 1
    assert main(["sarif", "owasp-pygoat", "-o", str(out), "--fail-on", "affected"]) == 0
    assert main(["sarif", "no-such-project"]) == 2
