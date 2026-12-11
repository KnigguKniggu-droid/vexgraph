import json

import pytest

from vexgraph import ingest_code, ingest_npm


LOCK = {
    "lockfileVersion": 3,
    "packages": {
        "": {"name": "app", "dependencies": {"a": "^1.0.0"}, "devDependencies": {"t": "1.0.0"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^2.0.0"}},
        "node_modules/b": {"version": "2.1.0"},
        "node_modules/a/node_modules/b": {"version": "1.0.0"},
        "node_modules/t": {"version": "1.0.0", "dev": True, "dependencies": {"b": "*"}},
    },
}


def test_npm_resolution_prefers_nested_copy():
    scan = ingest_npm.parse_lock(json.dumps(LOCK), "app", "app", "test")
    assert set(scan.releases) == {"npm:a@1.0.0", "npm:b@2.1.0", "npm:b@1.0.0", "npm:t@1.0.0"}
    assert ("npm:a@1.0.0", "npm:b@1.0.0", "^2.0.0") in scan.edges  # node resolution: nearest node_modules wins
    assert ("npm:t@1.0.0", "npm:b@2.1.0", "*") in scan.edges
    assert (None, "npm:t@1.0.0", "1.0.0") in scan.edges
    assert scan.releases["npm:t@1.0.0"].dev


def test_js_imports_and_members():
    src = """
    const jwt = require('jsonwebtoken')
    import { merge, cloneDeep as cd } from 'lodash'
    import express from 'express'
    import type { Request } from 'express'
    const x = require('./local')
    jwt.verify(token, key)
    """
    imps = ingest_code._js_imports(src)
    assert set(imps) == {"jsonwebtoken", "lodash", "express"}
    assert "verify" in imps["jsonwebtoken"].symbols
    assert {"merge", "cloneDeep"} <= imps["lodash"].symbols
    assert "Request" in imps["express"].symbols


def test_py_imports_map_module_to_distribution():
    src = "import yaml\nfrom PIL import Image, ImageMath\nfrom django.http import (\n  HttpResponse,\n  JsonResponse)\nyaml.load(f)\n"
    imps = ingest_code._py_imports(src)
    assert set(imps) == {"pyyaml", "pillow", "django"}
    assert "load" in imps["pyyaml"].symbols
    assert {"HttpResponse", "JsonResponse", "http"} <= imps["django"].symbols


def test_packages_named_in_strings_count_as_used():
    settings = 'INSTALLED_APPS = [\n    "allauth",\n    "allauth.account",\n]\nlog("hello world")\n'
    py = ingest_code._py_imports(settings)
    assert py["django-allauth"].by_string and py["django-allauth"].lines == [2, 3]
    js = ingest_code._js_imports("const express = require('express')\napp.set('view engine', 'hbs')\nres.render('index.html')\n")
    assert js["hbs"].by_string and not js["express"].by_string
    assert "index.html" not in js


def test_build_tooling_counts_as_test_code():
    assert ingest_code.TOOLING_HINT.search("Gruntfile.js")
    assert ingest_code.TOOLING_HINT.search("frontend/vite.config.ts")
    assert not ingest_code.TOOLING_HINT.search("src/app.config.ts")


def test_requires_txt_sections_become_markers():
    from vexgraph.ingest_pypi import _requires_txt
    assert _requires_txt("a>=1\n\n[crypto]\nb\n\n[:python_version < '3']\nc\n") == [
        "a>=1", 'b; extra == "crypto"', "c; (python_version < '3')"]


def test_guard_finds_install_targets():
    from vexgraph.guard import _targets
    assert _targets("cd app && npm install lodash@4.17.11 @types/node@20.1.0 -D") == [
        ("npm", "lodash", "4.17.11"), ("npm", "@types/node", "20.1.0")]
    assert _targets("pip install -r requirements.txt pyyaml==5.1 'requests[socks]'") == [
        ("pypi", "pyyaml", "5.1"), ("pypi", "requests", None)]
    assert _targets("ls -la; git status") == []


def test_legacy_license_shapes_become_strings():
    assert ingest_npm._license(["MIT", "Apache2"]) == "MIT OR Apache2"
    assert ingest_npm._license([{"type": "MIT", "url": "x"}]) == "MIT"
    assert ingest_npm._license({"type": "BSD"}) == "BSD"
    assert ingest_npm._license(None) is None


def test_orm_dialect_loads_its_driver():
    js = ingest_code._js_imports("const { Sequelize } = require('sequelize')\nnew Sequelize('db', '', '', { dialect: 'sqlite' })\n")
    assert js["sqlite3"].by_string and "(dialect: sqlite)" in js["sqlite3"].symbols


def test_npm_workspaces_are_linked_to_the_project():
    """A monorepo's members are links in package-lock.json. Without following them, every
    dependency of a workspace member had no chain back to the project."""
    import json as _json
    from vexgraph.ingest_npm import parse_lock
    lock = {"lockfileVersion": 3, "packages": {
        "": {"name": "mono", "workspaces": ["packages/*"], "dependencies": {"express": "^4"}},
        "node_modules/express": {"version": "4.17.1"},
        "node_modules/@acme/api": {"resolved": "packages/api", "link": True},
        "node_modules/@acme/web": {"resolved": "packages/web", "link": True},
        "packages/api": {"name": "@acme/api", "version": "1.0.0", "dependencies": {"lodash": "4.17.11"}},
        "packages/web": {"name": "@acme/web", "version": "1.0.0", "dependencies": {"@acme/api": "*"}},
        "node_modules/lodash": {"version": "4.17.11"},
    }}
    edges = parse_lock(_json.dumps(lock), "p", "p", "x").edges
    assert (None, "npm:@acme/api@1.0.0", "workspace") in edges
    assert ("npm:@acme/api@1.0.0", "npm:lodash@4.17.11", "4.17.11") in edges
    assert ("npm:@acme/web@1.0.0", "npm:@acme/api@1.0.0", "*") in edges


def test_hashed_and_odd_requirements_are_all_read():
    """pip-compile --generate-hashes output used to parse to nothing, so a scan reported no advisories at all."""
    from vexgraph.ingest_pypi import parse_requirements

    text = ("﻿# via pip-compile\r\n"
            "django==1.11 \\\r\n    --hash=sha256:aaaa \\\r\n    --hash=sha256:bbbb\r\n"
            "requests==2.5.0 ; python_version > '3' --hash=sha256:cccc  # pinned\n"
            "flask[async]==2.0.0\n-r other.txt\n-e git+https://github.com/x/y.git#egg=y\n--index-url https://pypi.org/simple\n"
            "pyyaml==5.1\t# comment\n")
    got = {name: pin for name, pin, _, _ in parse_requirements(text)}
    assert got == {"django": "1.11", "requests": "2.5.0", "flask": "2.0.0", "pyyaml": "5.1"}


@pytest.mark.parametrize("text", ["", "[1, 2]", "null", '"x"', '{"lockfileVersion": 3, "packages": [1]}',
                                  '{"lockfileVersion": 1, "dependencies": {}}', '{"packages": {', "[" * 100000])
def test_bad_lockfiles_fail_with_a_clear_message(text):
    from vexgraph.ingest_npm import parse_lock

    with pytest.raises(ValueError, match="package-lock.json"):
        parse_lock(text, "p", "p", "s")


def test_lockfile_with_a_bom_and_odd_entries_still_parses():
    import json

    from vexgraph.ingest_npm import parse_lock

    lock = {"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "^1"}}, "node_modules/a": {
        "version": "1.0.0", "dependencies": ["not", "a", "map"]}, "node_modules/b": "junk"}}
    scan = parse_lock("﻿" + json.dumps(lock), "p", "p", "s")
    assert list(scan.releases) == ["npm:a@1.0.0"]
