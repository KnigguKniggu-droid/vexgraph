"""Edge cases in the query presets and `vexgraph check` that used to give a quiet wrong answer."""
import json

import pytest

from vexgraph import queries as Q
from vexgraph import vex
from vexgraph.__main__ import main
from vexgraph.store import DEFAULT_STORE, Store


@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


def test_read_cypher_negative_limit_does_not_drop_rows(db):
    r = Q.read_cypher(db, "MATCH (p:Project) RETURN p.id AS id", limit=-1)
    assert r["count"] == 3
    assert r["rows"] == [] and r["truncated"]


@pytest.mark.parametrize("preset", [Q.why, Q.dependents])
def test_package_presets_reject_a_package_the_project_does_not_install(db, preset):
    """An agent that typos a package name must not read "no chains" as "nothing depends on it"."""
    with pytest.raises(KeyError, match="no-such-pkg is not installed in owasp-nodegoat"):
        preset(db, "owasp-nodegoat", "no-such-pkg")


def test_package_presets_still_answer_for_an_installed_package(db):
    assert Q.why(db, "owasp-nodegoat", "QS")["chains"]
    assert Q.dependents(db, "owasp-nodegoat", "qs")["releases"]


def test_check_refuses_a_baseline_written_for_another_project(tmp_path, capsys):
    """Advisory nodes are shared across projects, so another project's baseline would
    silently accept whatever the two have in common."""
    other = tmp_path / "juice.json"
    assert main(["check", "owasp-juice-shop", "--fail-on", "open", "--write-baseline", str(other)]) == 0
    capsys.readouterr()
    assert main(["check", "owasp-nodegoat", "--fail-on", "open", "--baseline", str(other)]) == 2
    err = capsys.readouterr().err
    assert "baseline was written for owasp-juice-shop, not owasp-nodegoat" in err


def test_check_accepts_its_own_baseline(tmp_path, capsys):
    own = tmp_path / "goat.json"
    assert main(["check", "owasp-nodegoat", "--fail-on", "open", "--write-baseline", str(own)]) == 0
    assert main(["check", "owasp-nodegoat", "--fail-on", "open", "--baseline", str(own)]) == 0
    assert "0 new since the baseline" in capsys.readouterr().out


@pytest.mark.parametrize("doc", [
    {"statements": [{"status": "affected"}]},
    {"failing": [{"id": "GHSA-hrpp-h998-j3pp"}]},
    {"failing": "GHSA-hrpp-h998-j3pp"},
])
def test_malformed_baseline_says_what_is_wrong(doc):
    with pytest.raises(ValueError, match="baseline"):
        vex.baseline_ids(doc)


def test_malformed_baseline_exits_2_on_the_command_line(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"failing": [{"id": "GHSA-hrpp-h998-j3pp"}]}))
    assert main(["check", "owasp-nodegoat", "--baseline", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "baseline" in err and "Traceback" not in err
