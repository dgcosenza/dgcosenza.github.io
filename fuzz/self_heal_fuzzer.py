#!/usr/bin/env python3
"""Atheris harness for CI failure log classification."""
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

    self_heal = load_module("self_heal_fuzz", ROOT / "scripts" / "self-heal-ci.py")

MAX_LEN = 65536


def TestOneInput(data: bytes) -> None:
    if len(data) > MAX_LEN:
        return
    split = data.find(b"\x00")
    if split < 0:
        job_bytes, log_bytes = data, data
    else:
        job_bytes, log_bytes = data[:split], data[split + 1 :]
    log_text = log_bytes.decode("utf-8", errors="replace")
    try:
        job = json.loads(job_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        job = {"name": "fuzz", "conclusion": "failure", "steps": [{"name": log_text[:80], "conclusion": "failure"}]}
    is_transient, reason = self_heal.classify_job_failure(job, log_text)
    if not isinstance(is_transient, bool) or not isinstance(reason, str):
        raise AssertionError("job classifier must return (bool, str)")
    should_rerun, transient, non_transient = self_heal.classify_run_failure(
        "failure",
        [(job if isinstance(job, dict) else {"name": "fuzz"}, log_text)],
    )
    if not isinstance(should_rerun, bool):
        raise AssertionError("run classifier must return a boolean decision")
    if not isinstance(transient, list) or not isinstance(non_transient, list):
        raise AssertionError("run classifier must return reason lists")
    if should_rerun and non_transient:
        raise AssertionError("fail-closed classifier reran a run that still has non-transient failures")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
