"""Windows reads and writes text as cp1252 unless told otherwise: web/app.js, README.md, lockfiles with
non-ASCII author names and SARIF output all broke there (Dec 11, windows-latest CI). Every text read or
write in the package, tests and bench must name its encoding."""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_every_text_read_and_write_names_its_encoding():
    missing = []
    for path in [*ROOT.glob("vexgraph/*.py"), *ROOT.glob("tests/*.py"), *ROOT.glob("bench/*.py")]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("read_text", "write_text")
                    and not any(k.arg == "encoding" for k in node.keywords)):
                missing.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert not missing, "pass encoding='utf-8' at: " + ", ".join(missing)
