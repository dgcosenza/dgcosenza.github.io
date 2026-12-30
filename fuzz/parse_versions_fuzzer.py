#!/usr/bin/env python3
"""Atheris harness for untrusted versions.json parsing."""
from __future__ import annotations

import json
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

    build_catalog = load_module("build_catalog_fuzz_versions", ROOT / "scripts" / "build-catalog.py")

MAX_LEN = 65536


def TestOneInput(data: bytes) -> None:
    if not data or len(data) > MAX_LEN:
        return
    text = data.decode("utf-8", errors="replace")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = text
    parsed = build_catalog.parse_versions(payload, "demo", "dgcosenza")
    if not isinstance(parsed, dict):
        raise AssertionError("parse_versions must return a dict")
    if not parsed:
        return
    if not isinstance(parsed.get("architectures"), list):
        raise AssertionError("architectures must be a list")
    if not isinstance(parsed.get("sizes_mb"), dict):
        raise AssertionError("sizes_mb must be a dict")
    if not isinstance(parsed.get("target_digests"), dict):
        raise AssertionError("target_digests must be a dict")
    if not isinstance(parsed.get("fixable_critical_high"), int):
        raise AssertionError("fixable_critical_high must be an int")
    if not isinstance(parsed.get("unfixed_cve_count"), int):
        raise AssertionError("unfixed_cve_count must be an int")
    if parsed["unfixed_cve_count"] < 0:
        raise AssertionError("unfixed_cve_count must be non-negative")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
