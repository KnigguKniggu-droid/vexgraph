"""Cached HTTP for registry lookups, so re-scans are fast and work offline."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx

from .store import ROOT

CACHE = ROOT / "data" / "cache"
_client = httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": "vexgraph/0.1"})


def _path(key: str) -> Path:
    return CACHE / (hashlib.sha1(key.encode()).hexdigest() + ".json")


def get_json(url: str, use_cache: bool = True):
    p = _path("GET " + url)
    if use_cache and p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    r = _client.get(url)
    data = r.json() if r.status_code == 200 else None
    if r.status_code in (200, 404):
        CACHE.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data), encoding="utf-8")
    return data


def post_json(url: str, body, use_cache: bool = True):
    key = "POST " + url + json.dumps(body, sort_keys=True)
    p = _path(key)
    if use_cache and p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    r = _client.post(url, json=body)
    r.raise_for_status()
    data = r.json()
    CACHE.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding="utf-8")
    return data


def get_text(url: str) -> str:
    r = _client.get(url)
    r.raise_for_status()
    return r.text


def cached(key: str, compute):
    """Memoise any JSON-able result on disk (used for metadata read out of archives)."""
    p = _path(key)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    data = compute()
    CACHE.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding="utf-8")
    return data


def get_bytes(url: str) -> bytes:
    r = _client.get(url, timeout=120)
    r.raise_for_status()
    return r.content
