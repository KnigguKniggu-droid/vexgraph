"""A typo on the command line gets a one-line error and exit 2, never a traceback or check's exit 1."""
from vexgraph.__main__ import main


def test_unknown_project_lists_the_real_ones(capsys):
    assert main(["funnel", "no-such-project"]) == 2
    err = capsys.readouterr().err
    assert "no project 'no-such-project'" in err and "owasp-nodegoat" in err
    assert "Traceback" not in err


def test_bad_version_and_missing_file(capsys):
    assert main(["simulate", "owasp-nodegoat", "qs", "banana"]) == 2
    assert main(["check", "owasp-nodegoat", "--baseline", "/no/such/baseline.json"]) == 2
    err = capsys.readouterr().err
    assert "not a valid npm version" in err and "no such file or folder" in err
