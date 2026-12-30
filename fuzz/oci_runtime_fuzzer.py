#!/usr/bin/env python3
"""Atheris harness for OCI config and entrypoint runtime-posture parsing."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

import atheris

def _repo_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parents[1]


ROOT = _repo_root()
sys.path.insert(0, str(ROOT / "fuzz"))

with atheris.instrument_imports():
    from loader import load_module

    build_catalog = load_module("build_catalog_fuzz_oci", ROOT / "scripts" / "build-catalog.py")

MAX_LEN = 65536


def TestOneInput(data: bytes) -> None:
    if not data or len(data) > MAX_LEN:
        return
    text = data.decode("utf-8", errors="replace")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = {"config": {"User": text, "Env": [text], "Cmd": [text]}}

    def _fake_http(url: str, token: str | None = None, timeout: int = 20, attempts: int = 1):
        if "git/trees" in url:
            return {"tree": [{"type": "blob", "path": "entrypoint.sh"}, {"type": "blob", "path": "defaults/app.conf"}]}
        if "/contents/" in url:
            encoded = __import__("base64").b64encode(text.encode("utf-8", errors="replace")).decode("ascii")
            return {"content": encoded}
        return None

    with mock.patch.object(build_catalog, "_fetch_ghcr_oci_config", return_value=payload):
        with mock.patch.object(build_catalog, "http_get_json", side_effect=_fake_http):
            mode, user = build_catalog.classify_runtime_posture(
                "dgcosenza", "demo-docker", "demo", "ghcr.io/dgcosenza/demo@sha256:abc", None, {}
            )
    if mode not in build_catalog.VALID_RUNTIME_MODES:
        raise AssertionError(f"invalid runtime mode {mode!r}")
    if not isinstance(user, str):
        raise AssertionError("runtime user must be a string")

    if build_catalog.PRIV_DROP_RE.search(text) and not isinstance(text, str):
        raise AssertionError("privilege-drop regex received a non-string")
    match = build_catalog.CONF_USER_RE.search(text)
    if match is not None and not any(match.groups()):
        raise AssertionError("config user regex matched without a captured user")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
