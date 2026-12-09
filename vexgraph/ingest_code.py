"""Source code -> which packages the app's own code actually imports, and
which of their functions it touches.

This is the layer that separates "a vulnerable version is installed" from
"our code can reach it". It is static and approximate: regexes over
JS/TS and Python imports, plus member calls on the imported binding.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from packaging.utils import canonicalize_name

JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
PY_EXT = {".py"}
SKIP_DIRS = {"node_modules", ".git", "dist", "build", "coverage", ".venv", "venv", "__pycache__",
             "vendor", "bower_components", ".next", "site-packages"}
TEST_HINT = re.compile(r"(^|/)(tests?|spec|specs|__tests__|cypress|e2e|test_[^/]*|[^/]*\.(spec|test)\.[a-z]+)(/|$)", re.I)
# Build and dev tooling: runs on a developer's machine or in CI, never in the deployed app.
TOOLING_HINT = re.compile(r"(^|/)(gruntfile|gulpfile|karma\.conf|protractor\.conf|webpack\.[\w.]*|(vite|vitest|jest|webpack|rollup|babel|eslint|prettier|postcss|tailwind|playwright|cypress|stylelint|commitlint|tsup|esbuild)\.config)\.[cm]?[jt]s$", re.I)
MAX_FILE = 200_000
MAX_FILES = 4000
MAX_TEXT = 60_000

# Python import name -> PyPI distribution name, for the common mismatches.
PY_MODULE_TO_DIST = {
    "yaml": "pyyaml", "jwt": "pyjwt", "PIL": "pillow", "cv2": "opencv-python", "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
    "crispy_forms": "django-crispy-forms", "allauth": "django-allauth", "Crypto": "pycryptodome",
    "OpenSSL": "pyopenssl", "jose": "python-jose", "magic": "python-magic", "git": "gitpython",
    "attr": "attrs", "google": "protobuf", "dj_database_url": "dj-database-url", "openid": "python3-openid",
    "requests_oauthlib": "requests-oauthlib", "argon2": "argon2-cffi", "docker": "docker",
}

JS_IMPORT = re.compile(
    r"""(?:import\s+(?P<clause>[\w*\s{},$]+?)\s+from\s+|import\s*\(\s*|require\s*\(\s*|import\s+)['"](?P<mod>[^'"\s]+)['"]"""
)
JS_REQUIRE_BIND = re.compile(
    r"""(?:const|let|var)\s+(?P<bind>[\w$]+|\{[^}]*\})\s*=\s*require\s*\(\s*['"](?P<mod>[^'"]+)['"]\s*\)"""
)
PY_IMPORT = re.compile(r"^\s*import\s+([\w\.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w\.]+(?:\s+as\s+\w+)?)*)", re.M)
PY_FROM = re.compile(r"^[ \t]*from[ \t]+([\w\.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n#]+)", re.M)
# A whole string literal that could name a package or module: frameworks load these at runtime
# (Django INSTALLED_APPS, include("x.urls"), Express app.set('view engine', 'hbs'), plugin lists).
STRING_REF = re.compile(r"""(['"])(@?[A-Za-z_][\w.\-]*(?:/[\w.\-]+)?)\1""")


@dataclass
class Import:
    package: str  # registry name: npm 'express', pypi 'django'
    symbols: set[str] = field(default_factory=set)
    lines: list[int] = field(default_factory=list)
    by_string: bool = False  # only named in a string literal (INSTALLED_APPS, 'view engine', plugin lists)


@dataclass
class SourceFile:
    path: str
    language: str
    test: bool
    loc: int
    text: str
    imports: dict[str, Import] = field(default_factory=dict)


def _js_pkg(mod: str) -> str | None:
    if mod.startswith((".", "/", "node:")) or mod.startswith("~"):
        return None
    parts = mod.split("/")
    return "/".join(parts[:2]) if mod.startswith("@") and len(parts) > 1 else parts[0]


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _js_imports(text: str) -> dict[str, Import]:
    out: dict[str, Import] = {}
    bindings: dict[str, str] = {}
    for m in JS_IMPORT.finditer(text):
        pkg = _js_pkg(m.group("mod"))
        if not pkg:
            continue
        imp = out.setdefault(pkg, Import(pkg))
        imp.lines.append(_line_of(text, m.start()))
        clause = (m.group("clause") or "").strip()
        if clause:
            named = re.search(r"\{([^}]*)\}", clause)
            if named:
                for s in named.group(1).split(","):
                    s = s.strip().removeprefix("type ").split(" as ")[0].strip()
                    if s:
                        imp.symbols.add(s)
            default = re.match(r"([\w$]+)", clause.replace("* as", "").strip())
            if default:
                bindings[default.group(1)] = pkg
    for m in JS_REQUIRE_BIND.finditer(text):
        pkg = _js_pkg(m.group("mod"))
        if not pkg:
            continue
        bind = m.group("bind")
        imp = out.setdefault(pkg, Import(pkg))
        if bind.startswith("{"):
            for s in bind.strip("{} ").split(","):
                s = s.split(":")[0].strip()
                if s:
                    imp.symbols.add(s)
        else:
            bindings[bind] = pkg
    for name, pkg in bindings.items():
        for call in re.finditer(rf"(?<![\w$.]){re.escape(name)}\.([\w$]+)", text):
            out[pkg].symbols.add(call.group(1))
        if re.search(rf"(?<![\w$.]){re.escape(name)}\s*\(", text):
            out[pkg].symbols.add("(default)")
    _string_refs(text, out, lambda lit: None if "." in lit.split("/")[-1] else _js_pkg(lit))
    _driver_refs(text, out)
    return out


# Packages a framework loads from a different name than the one in the string.
# Sequelize/Knex/TypeORM pick their database driver from the dialect or client.
DRIVER_FOR = {"sqlite": "sqlite3", "postgres": "pg", "postgresql": "pg", "mysql": "mysql2",
              "mariadb": "mariadb", "mssql": "tedious", "oracle": "oracledb"}
DIALECT = re.compile(r"""\b(dialect|client|type)\s*:\s*['"](\w+)['"]""")


def _driver_refs(text: str, out: dict[str, Import]) -> None:
    for m in DIALECT.finditer(text):
        pkg = DRIVER_FOR.get(m.group(2).lower())
        if pkg and pkg not in out:
            imp = out.setdefault(pkg, Import(pkg, by_string=True))
            imp.symbols.add(f"({m.group(1)}: {m.group(2)})")
            imp.lines.append(_line_of(text, m.start()))


def _string_refs(text: str, out: dict[str, Import], to_pkg) -> None:
    """Add packages named only in string literals. The loader keeps these only
    for direct dependencies, so a stray word in a log message can't match
    some deep transitive package."""
    for m in STRING_REF.finditer(text):
        pkg = to_pkg(m.group(2))
        if not pkg or pkg in out and not out[pkg].by_string:
            continue
        imp = out.setdefault(pkg, Import(pkg, by_string=True))
        imp.symbols.add("(string)")
        if len(imp.lines) < 20:
            imp.lines.append(_line_of(text, m.start()))


def _py_dist(module: str) -> str:
    top = module.split(".")[0]
    return canonicalize_name(PY_MODULE_TO_DIST.get(top, top))


def _py_imports(text: str) -> dict[str, Import]:
    out: dict[str, Import] = {}
    aliases: dict[str, str] = {}
    for m in PY_IMPORT.finditer(text):
        for part in m.group(1).split(","):
            part = part.strip()
            name, _, alias = part.partition(" as ")
            dist = _py_dist(name.strip())
            imp = out.setdefault(dist, Import(dist))
            imp.lines.append(_line_of(text, m.start()))
            aliases[(alias or name.split(".")[0]).strip()] = dist
    for m in PY_FROM.finditer(text):
        if m.group(1).startswith("."):
            continue
        dist = _py_dist(m.group(1))
        imp = out.setdefault(dist, Import(dist))
        imp.lines.append(_line_of(text, m.start()))
        sub = m.group(1).split(".")[1:]
        imp.symbols.update(sub)
        for s in m.group(2).strip("() \n").replace("\\", "").split(","):
            s = s.strip().split(" as ")[0].strip()
            if s and s != "*":
                imp.symbols.add(s)
    for name, dist in aliases.items():
        for call in re.finditer(rf"(?<![\w.]){re.escape(name)}\.(\w+)", text):
            out[dist].symbols.add(call.group(1))
    _string_refs(text, out, lambda lit: None if "/" in lit or "-" in lit else _py_dist(lit))
    return out


def scan_source(root: str) -> list[SourceFile]:
    """Source files that import something. Stops at MAX_FILES; check len() == MAX_FILES."""
    files: list[SourceFile] = []
    base = Path(root)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = Path(dirpath) / fn
            ext = p.suffix.lower()
            if ext not in JS_EXT | PY_EXT or fn.endswith((".min.js", ".d.ts")):
                continue
            try:
                if p.stat().st_size > MAX_FILE:
                    continue
                text = p.read_text(errors="replace")
            except OSError:
                continue
            rel = p.relative_to(base).as_posix()
            lang = "python" if ext in PY_EXT else "javascript"
            imps = _py_imports(text) if lang == "python" else _js_imports(text)
            if not imps:
                continue
            files.append(SourceFile(rel, lang, bool(TEST_HINT.search(rel) or TOOLING_HINT.search(rel)), text.count("\n") + 1,
                                    text[:MAX_TEXT], imps))
            if len(files) >= MAX_FILES:
                return files
    return files
