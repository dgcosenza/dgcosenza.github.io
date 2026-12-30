#!/usr/bin/env python3
"""Atheris harness for catalog text sanitizers, URL allowlisting, and GHCR HTML."""
from __future__ import annotations

import sys
from pathlib import Path

import atheris

def _repo_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[1]


ROOT = _repo_root()
sys.path.insert(0, str(ROOT / "fuzz"))

with atheris.instrument_imports():
    from loader import load_module

    build_catalog = load_module("build_catalog_fuzz_text", ROOT / "scripts" / "build-catalog.py")

MAX_LEN = 65536
FALLBACK = "https://fallback.example/safe"


def TestOneInput(data: bytes) -> None:
    if len(data) > MAX_LEN:
        return
    text = data.decode("utf-8", errors="replace")
    sanitized = build_catalog.sanitize_text(text)
    if not isinstance(sanitized, str):
        raise AssertionError("sanitize_text must return str")
    if "\u2014" in sanitized or "\u2015" in sanitized or "\u2026" in sanitized:
        raise AssertionError("sanitize_text leaked forbidden typography")

    safe = build_catalog._safe_https_url(text, FALLBACK)
    if safe != FALLBACK:
        if not safe.lower().startswith("https://"):
            raise AssertionError("allowlisted URL must stay https")
        if any(ord(ch) < 32 or ch.isspace() for ch in safe):
            raise AssertionError("allowlisted URL contains whitespace or control characters")

    downloads = build_catalog.parse_ghcr_downloads_html(text)
    if downloads is not None and (not isinstance(downloads, int) or downloads < 0):
        raise AssertionError("GHCR download parser must return a non-negative int or None")

    compact = build_catalog.short_runtime_user(text)
    if not isinstance(compact, str):
        raise AssertionError("short_runtime_user must return str")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
