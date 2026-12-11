"""Install guard: hallucinated package names are blocked, one-letter look-alikes ask the user."""
import io
import json

from vexgraph import guard


def _hook(monkeypatch, command):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_input": {"command": command}})))
    return guard.hook_main()


def test_edit_distance_one():
    assert guard._near("lodahs", "lodash")      # adjacent swap
    assert guard._near("expres", "express")     # deletion
    assert guard._near("reqeusts", "requests")  # adjacent swap
    assert not guard._near("express", "express")
    assert not guard._near("react", "preact-x")


def test_lookalike_needs_a_near_name_that_is_not_itself_known():
    names = {"lodash", "express", "django"}
    assert guard.lookalike("npm", "lodahs", names) == "lodash"
    assert guard.lookalike("npm", "lodash", names) is None
    assert guard.lookalike("pypi", "Djnago", names) == "django"
    assert guard.lookalike("npm", "ws", names) is None  # too short to call


def test_package_that_does_not_exist_is_blocked(monkeypatch, capsys):
    monkeypatch.setattr(guard, "exists", lambda eco, name: False)
    assert _hook(monkeypatch, "npm install express-jwt-validator-pro") == 2
    assert "does not exist" in capsys.readouterr().err


def test_registry_unreachable_fails_open(monkeypatch):
    monkeypatch.setattr(guard, "exists", lambda eco, name: None)
    monkeypatch.setattr(guard, "known_names", lambda eco: set())
    monkeypatch.setattr(guard, "_npm_version", lambda name, ver: None)
    assert _hook(monkeypatch, "npm install something-real") == 0


def test_lookalike_asks_the_user(monkeypatch, capsys):
    monkeypatch.setattr(guard, "exists", lambda eco, name: True)
    monkeypatch.setattr(guard, "known_names", lambda eco: {"lodash"})
    monkeypatch.setattr(guard, "_npm_version", lambda name, ver: "0.0.1-security")
    monkeypatch.setattr(guard.ingest_npm, "add_vulns", lambda scan: None)
    assert _hook(monkeypatch, "npm install lodahs") == 0
    out = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "lodash" in out["permissionDecisionReason"]


import pytest


@pytest.mark.parametrize("command,expected", [
    ("npm install left-padd", [("npm", "left-padd", None)]),
    ("pnpm add left-padd", [("npm", "left-padd", None)]),
    ("yarn add left-padd", [("npm", "left-padd", None)]),
    ("bun add left-padd", [("npm", "left-padd", None)]),
    ("bun install left-padd", [("npm", "left-padd", None)]),
    ("npx -y create-vite-pro@latest my-app", [("npm", "create-vite-pro", "latest")]),
    ("npx -p some-pkg some-cmd", [("npm", "some-pkg", None)]),
    ("pnpm dlx left-padd", [("npm", "left-padd", None)]),
    ("yarn dlx left-padd", [("npm", "left-padd", None)]),
    ("bunx left-padd --flag", [("npm", "left-padd", None)]),
    ("pip3 install reqeusts", [("pypi", "reqeusts", None)]),
    ("python -m pip install reqeusts", [("pypi", "reqeusts", None)]),
    ("uv pip install reqeusts", [("pypi", "reqeusts", None)]),
    ("uv add reqeusts", [("pypi", "reqeusts", None)]),
    ('uv add "httpx>=0.27"', [("pypi", "httpx", ">=0.27")]),
    ("poetry add reqeusts==2.0", [("pypi", "reqeusts", "2.0")]),
    ("poetry add flask@2.3.0", [("pypi", "flask", "2.3.0")]),
    ("pdm add djangoo", [("pypi", "djangoo", None)]),
    ("pipx install httpie", [("pypi", "httpie", None)]),
    ("uvx ruff-fake check .", [("pypi", "ruff-fake", None)]),
    ("sudo pip install flask", [("pypi", "flask", None)]),
    ("npm install react && npm i left-padd", [("npm", "react", None), ("npm", "left-padd", None)]),
    ("pip install -e . && npm install ./local", []),
    ("npm install", []),
    ("git status", []),
])
def test_every_major_installer_is_parsed(command, expected):
    assert guard._targets(command) == expected


def test_hook_fails_open_on_bad_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    assert guard.hook_main() == 0
    assert "expected a Claude Code hook event" in capsys.readouterr().err


# An agent can put almost anything in front of an installer. Each of these slipped
# past the guard before commands were normalized (Dec 11 stress test).
@pytest.mark.parametrize("command,expected", [
    ("env CI=1 npm install evilpkg", [("npm", "evilpkg", None)]),
    ("CI=1 npm install evilpkg", [("npm", "evilpkg", None)]),
    ("echo hi\nnpm install evilpkg", [("npm", "evilpkg", None)]),
    ("sleep 1 & npm install evilpkg", [("npm", "evilpkg", None)]),
    ('bash -c "npm install evilpkg"', [("npm", "evilpkg", None)]),
    ('sh -lc "pip install evilpkg"', [("pypi", "evilpkg", None)]),
    ("echo $(npm i evilpkg)", [("npm", "evilpkg", None)]),
    ("python3.12 -m pip install evilpkg", [("pypi", "evilpkg", None)]),
    ("/usr/bin/pip3.11 install evilpkg", [("pypi", "evilpkg", None)]),
    ("npm.cmd install evilpkg", [("npm", "evilpkg", None)]),
    ("npm --prefix web install evilpkg", [("npm", "evilpkg", None)]),
    ("pnpm -C web add evilpkg", [("npm", "evilpkg", None)]),
    ("yarn global add evilpkg", [("npm", "evilpkg", None)]),
    ("sudo -E time nohup pip install evilpkg", [("pypi", "evilpkg", None)]),
    ("command npm i evilpkg", [("npm", "evilpkg", None)]),
    ("(cd web && npm i evilpkg)", [("npm", "evilpkg", None)]),
    ("uv tool install evilpkg", [("pypi", "evilpkg", None)]),
    ("pipx run evilpkg", [("pypi", "evilpkg", None)]),
    ("cd web; npm ci", []),
    ("echo npm install evilpkg", []),
])
def test_wrapped_installs_are_still_seen(command, expected):
    assert guard._targets(command) == expected


def test_extra_index_asks_the_user(monkeypatch, capsys):
    monkeypatch.setattr(guard, "check", lambda command: [])
    assert _hook(monkeypatch, "pip install --extra-index-url https://pkgs.example.com/simple internal-lib") == 0
    out = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "dependency confusion" in out["permissionDecisionReason"]
    assert guard.alt_indexes("npm install --registry=https://registry.npmjs.org/ lodash") == []
    assert guard.alt_indexes("pip install -i https://pypi.org/simple requests") == []


# Version specs that used to slip through (Dec 11 stress test): a range was checked as the latest release, or
# not at all, while the installer would pick an old known-bad version.
@pytest.mark.parametrize("command,expected", [
    ("npm i 'lodash@<4.17.12'", [("npm", "lodash", "<4.17.12")]),
    ('npm i "lodash@4.17.10 || 4.17.11"', [("npm", "lodash", "4.17.10 || 4.17.11")]),
    ("npm i foo@npm:lodash@4.17.11", [("npm", "lodash", "4.17.11")]),
    ("npm i -p lodash@4.17.11", [("npm", "lodash", "4.17.11")]),
    ("pip install 'django<1.12'", [("pypi", "django", "<1.12")]),
    ("pip install 'django == 1.11'", [("pypi", "django", "1.11")]),
    ("pip install django===1.11", [("pypi", "django", "1.11")]),
    ("pip install 'django==1.11.*'", [("pypi", "django", "==1.11.*")]),
    ("pip install django~=1.11.0", [("pypi", "django", "~=1.11.0")]),
    ("pip install --target out django==1.11", [("pypi", "django", "1.11")]),
    ("""pip install 'requests[socks]==2.5.0; python_version>"3"'""", [("pypi", "requests", "2.5.0")]),
    ("poetry add django@^1.11", [("pypi", "django", ">=1.11,<2")]),
    ("poetry add django@~1.11", [("pypi", "django", ">=1.11,<1.12")]),
    ("poetry add 'django@>=1.11,<1.12'", [("pypi", "django", ">=1.11,<1.12")]),
    ("pip install git+https://github.com/x/y.git", []),
])
def test_version_specs_are_kept(command, expected):
    assert guard._targets(command) == expected


def _fake_registries(monkeypatch, npm_versions=(), pypi_releases=()):
    monkeypatch.setattr(guard, "exists", lambda eco, name: True)
    monkeypatch.setattr(guard, "known_names", lambda eco: set())
    monkeypatch.setattr(guard.http, "get_json", lambda url, use_cache=True: {"versions": {v: {} for v in npm_versions}})
    monkeypatch.setattr(guard.ingest_pypi, "http", type("H", (), {"get_json": staticmethod(
        lambda url, use_cache=True: {"releases": {v: [{"yanked": False}] for v in pypi_releases}})}))
    seen = []

    def add_vulns(scan):
        for rel in scan.releases.values():
            seen.append(rel.version)
            if rel.version == "4.17.11":
                scan.vulns["GHSA-jf85-cpcp-j695"] = type("V", (), {"id": "GHSA-jf85-cpcp-j695", "severity": "critical",
                                                                    "summary": "Prototype Pollution in lodash"})()
    monkeypatch.setattr(guard.ingest_npm, "add_vulns", add_vulns)
    return seen


def test_npm_range_is_checked_at_the_version_npm_would_install(monkeypatch, capsys):
    seen = _fake_registries(monkeypatch, npm_versions=["4.17.10", "4.17.11", "4.17.21"])
    assert _hook(monkeypatch, "npm i 'lodash@<4.17.12'") == 2
    assert seen == ["4.17.11"] and "GHSA-jf85-cpcp-j695" in capsys.readouterr().err


def test_pypi_range_is_checked_at_the_version_pip_would_install(monkeypatch):
    _fake_registries(monkeypatch, pypi_releases=["1.11", "1.11.29", "4.2"])
    asked = []
    monkeypatch.setattr(guard.ingest_pypi, "_release_json",
                        lambda name, ver: asked.append(ver) or {"info": {"version": ver or "4.2"}, "releases": {
                            "1.11": [{}], "1.11.29": [{}], "4.2": [{}]}, "vulnerabilities": []})
    assert guard._pypi_version("django", "<1.12") == "1.11.29"
    assert guard._pypi_version("django", ">=1.11,<2") == "1.11.29"
    assert guard._pypi_version("django", "==1.11.*") == "1.11.29"
    assert guard._pypi_version("django", "1.11") == "1.11"


def test_a_spec_nothing_satisfies_asks_the_user(monkeypatch, capsys):
    _fake_registries(monkeypatch, npm_versions=["1.0.0"])
    assert _hook(monkeypatch, "npm i 'left-pad@>=9'") == 0
    out = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask" and "could not tell which version" in out["permissionDecisionReason"]


def test_partial_v_version_is_a_range_not_a_dist_tag(monkeypatch):
    seen = _fake_registries(monkeypatch, npm_versions=["4.16.0", "4.17.11", "4.17.21"])
    assert guard._npm_version("lodash", "v4.17") == "4.17.21"
    assert guard._npm_version("lodash", "v4.16") == "4.16.0"
    assert seen == []
