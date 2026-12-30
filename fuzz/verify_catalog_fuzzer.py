#!/usr/bin/env python3
"""Atheris harness for the publish completeness gate."""
from __future__ import annotations

import sys
import tempfile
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

    verify_catalog = load_module(
        "verify_catalog_fuzz", ROOT / ".github" / "scripts" / "verify-catalog.py"
    )

MAX_LEN = 65536
_TMP = tempfile.TemporaryDirectory(prefix="catalog-fuzz-")
_SITE = Path(_TMP.name)


def TestOneInput(data: bytes) -> None:
    if len(data) > MAX_LEN:
        return
    split = data.find(b"\x00")
    if split < 0:
        catalog_bytes, page_bytes = data, b"<html><body>catalog</body></html>"
    else:
        catalog_bytes, page_bytes = data[:split], data[split + 1 :]
    (_SITE / "catalog.json").write_bytes(catalog_bytes)
    (_SITE / "index.html").write_bytes(page_bytes)
    errors = verify_catalog.verify_site(_SITE, min_images=1)
    if not isinstance(errors, list) or any(not isinstance(item, str) for item in errors):
        raise AssertionError("verify_site must return a list of error strings")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
