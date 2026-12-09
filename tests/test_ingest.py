import json

from faultline import ingest_code, ingest_npm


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
