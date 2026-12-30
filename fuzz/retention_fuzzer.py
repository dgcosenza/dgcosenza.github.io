#!/usr/bin/env python3
"""Atheris harness for retention tag classification and versions.json image discovery."""
from __future__ import annotations

import json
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

    cleanup = load_module("registry_cleanup_fuzz", ROOT / "scripts" / "registry-cleanup.py")

MAX_LEN = 65536
_TMP = tempfile.TemporaryDirectory(prefix="retention-fuzz-")
_VERSIONS = Path(_TMP.name) / "versions.json"
_POLICY = Path(_TMP.name) / "retention-policy.json"


def TestOneInput(data: bytes) -> None:
    if len(data) > MAX_LEN:
        return
    text = data.decode("utf-8", errors="replace")
    kind, track = cleanup.classify_tag(text)
    if kind not in {"floating", "referrer", "dated", "sha", "version"}:
        raise AssertionError(f"unexpected tag kind {kind!r}")
    if not isinstance(track, str):
        raise AssertionError("track must be a string")
    digest = cleanup.extract_referrer_target_digest(text)
    if digest is not None and not digest.startswith("sha256:"):
        raise AssertionError("referrer digest must use the sha256: prefix")
    stamp = cleanup.parse_iso_utc(text)
    if stamp.tzinfo is None:
        raise AssertionError("parsed timestamps must be timezone-aware")
    cleanup.effective_tag_timestamp(
        cleanup.TagEntry(name=text[:200], updated_at=stamp, digest="sha256:" + ("a" * 64))
    )

    _VERSIONS.write_bytes(data)
    images = cleanup.resolve_images_from_versions_json(_VERSIONS, "demo")
    if not isinstance(images, list) or not images or any(not isinstance(item, str) for item in images):
        raise AssertionError("image discovery must return a non-empty list of strings")

    _POLICY.write_bytes(data)
    policy = cleanup.RetentionPolicy.from_file(_POLICY)
    if policy.dated_max_age_days < 0:
        raise AssertionError("policy ages must stay numeric")

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, list):
        entries = []
        for item in payload[:32]:
            if isinstance(item, dict) and item.get("name"):
                entries.append(
                    cleanup.TagEntry(
                        name=str(item.get("name")),
                        updated_at=cleanup.parse_iso_utc(str(item.get("updated_at") or "")),
                        digest=str(item.get("digest") or ""),
                    )
                )
        kept, pruned = cleanup.plan_tag_retention(entries, policy)
        if not isinstance(kept, set) or not isinstance(pruned, dict):
            raise AssertionError("retention planner must return keep/prune collections")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
