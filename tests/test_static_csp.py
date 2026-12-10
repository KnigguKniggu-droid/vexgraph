"""The committed Pages demo keeps its CSP, and the CSP's script hash matches every inline script.
(export-static regenerates docs/index.html, so this catches an export that drops or breaks it.)"""
import base64
import hashlib
import re
from pathlib import Path

INDEX = Path(__file__).resolve().parents[1] / "docs" / "index.html"


def test_pages_csp_covers_inline_scripts():
    html = INDEX.read_text()
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)
    assert csp, "docs/index.html lost its Content-Security-Policy"
    assert "connect-src 'self' https://api.anthropic.com;" in csp.group(1)
    hashes = set(re.findall(r"'sha256-([^']+)'", csp.group(1)))
    inline = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html, re.S)
    assert inline
    for body in inline:
        assert base64.b64encode(hashlib.sha256(body.encode()).digest()).decode() in hashes
