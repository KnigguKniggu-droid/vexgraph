"""Offline text embeddings for vulnerability descriptions.

No model download and no API key: words and word pairs are hashed into a
fixed 256-dimension vector (the signed hashing trick), with a small
synonym table so that, say, "XSS" and "cross-site scripting" land
together. It is lexical rather than deep-semantic, but it is
deterministic, so a query embedded today matches vectors stored yesterday.
"""

from __future__ import annotations

import hashlib
import math
import re

from .store import EMBED_DIM

_SYNONYMS = {
    "xss": "cross site scripting",
    "csrf": "cross site request forgery",
    "ssrf": "server side request forgery",
    "rce": "remote code execution",
    "redos": "regular expression denial of service",
    "dos": "denial of service",
    "sqli": "sql injection",
    "xxe": "xml external entity",
    "prototype": "prototype pollution",
    "traversal": "path traversal directory",
    "deserialization": "unsafe deserialization untrusted data",
}
_STOP = set(
    "a an the of in on to and or for with by from is are be this that via when which "
    "allows allow could can may versions version before after prior package".split()
)


def _tokens(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    out: list[str] = []
    for w in words:
        if w in _STOP or len(w) < 2:
            continue
        out.append(w)
        if w in _SYNONYMS:
            out.extend(_SYNONYMS[w].split())
    return out


def embed(text: str) -> list[float]:
    vec = [0.0] * EMBED_DIM
    toks = _tokens(text)
    feats = toks + [f"{a}_{b}" for a, b in zip(toks, toks[1:])]
    for f in feats:
        h = hashlib.blake2b(f.encode(), digest_size=8).digest()
        idx = int.from_bytes(h[:4], "little") % EMBED_DIM
        sign = 1.0 if h[4] & 1 else -1.0
        vec[idx] += sign * (1.0 if "_" not in f else 0.5)
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]
