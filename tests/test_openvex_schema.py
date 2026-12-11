"""Every project's OpenVEX export validates against the official OpenVEX 0.2.0 JSON schema
(vendored from github.com/openvex/spec, Apache-2.0, in tests/data)."""
import json
from pathlib import Path

import jsonschema
import pytest

from vexgraph import vex
from vexgraph.store import DEFAULT_STORE, Store

SCHEMA = json.loads((Path(__file__).parent / "data" / "openvex_json_schema.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def db():
    s = Store(DEFAULT_STORE, read_only=True)
    yield s
    s.close()


@pytest.mark.parametrize("pid", ["owasp-juice-shop", "owasp-nodegoat", "owasp-pygoat"])
def test_openvex_matches_official_schema(db, pid):
    doc = json.loads(json.dumps(vex.openvex(db, pid), default=str))
    errors = list(jsonschema.Draft202012Validator(SCHEMA).iter_errors(doc))
    assert not errors, [f"{list(e.path)}: {e.message}" for e in errors[:5]]
    assert doc["statements"]
