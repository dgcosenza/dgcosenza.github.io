"""Unit tests for the container registry retention & cleanup engine."""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rc = load_module("registry_cleanup", ROOT / "scripts" / "registry-cleanup.py")


class RetentionClassificationTests(unittest.TestCase):
    def test_classify_all_catalog_tag_families(self) -> None:
        cases = {
            "latest": ("floating", "floating"),
            "latest-11.8": ("floating", "floating"),
            "2022-latest": ("floating", "floating"),
            "11.8": ("floating", "floating"),
            "12.3": ("floating", "floating"),
            "8.4": ("floating", "floating"),
            "8": ("floating", "floating"),
            "2025": ("floating", "floating"),
            "nightly": ("floating", "floating"),
            "35.0.4-20261219": ("dated", "35.0"),
            "11.8.10-20261125": ("dated", "11.8"),
            "12.3.4-20261125": ("dated", "12.3"),
            "17.0.0-dev-064a41b-20261219": ("dated", "17.0"),
            "sha-d92edce": ("sha", "default"),
            "11.8-sha-d92edce": ("sha", "11.8"),
            "12.3-sha-7812344": ("sha", "12.3"),
            "35.0.4": ("version", "35.0"),
            "1.0.20260223": ("version", "1.0"),
            "2026.12.2": ("version", "2026.12"),
            "qemu-v11.0.2": ("version", "default"),
            "0.74-3": ("version", "0.74"),
            "3.22a": ("version", "3.22"),
            "1.27b": ("version", "1.27"),
            "1.43.6.11212-fa660d0cd": ("version", "1.43"),
            f"sha256-{'a' * 64}": ("referrer", "referrer"),
            f"sha256-{'b' * 64}.sig": ("referrer", "referrer"),
        }
        for tag, expected in cases.items():
            self.assertEqual(rc.classify_tag(tag), expected, msg=f"tag={tag}")

    def test_policy_file_loads_exact_defaults(self) -> None:
        pol = rc.RetentionPolicy.from_file(ROOT / "retention-policy.json")
        self.assertEqual(pol.dated_max_age_days, 30)
        self.assertEqual(pol.dated_min_keep, 14)
        self.assertEqual(pol.sha_max_age_days, 14)
        self.assertEqual(pol.sha_min_keep, 7)
        self.assertEqual(pol.version_min_age_days, 30)
        self.assertEqual(pol.version_min_keep, 3)
        self.assertEqual(pol.untagged_max_age_days, 14)


class RetentionDecisionTests(unittest.TestCase):
    def test_protects_floating_recent_floors_shared_digests_and_live_referrers(self) -> None:
        now = dt.datetime(2026, 12, 19, 12, 0, tzinfo=dt.timezone.utc)
        pol = rc.RetentionPolicy(
            dated_max_age_days=30,
            dated_min_keep=2,
            sha_max_age_days=14,
            sha_min_keep=2,
            version_min_age_days=30,
            version_min_keep=2,
            untagged_max_age_days=14,
        )
        live_hex = "1" * 64
        dead_hex = "2" * 64
        entries = [
            rc.TagEntry("latest", now - dt.timedelta(days=90), f"sha256:{live_hex}"),
            rc.TagEntry("12.3", now - dt.timedelta(days=90), f"sha256:{live_hex}"),
            # Dated snapshots: 2 newest kept by floor, 1 old on live digest kept, 1 old on dead digest pruned
            rc.TagEntry("12.3.4-20261218", now - dt.timedelta(days=1), "sha256:aaa"),
            rc.TagEntry("12.3.4-20261201", now - dt.timedelta(days=18), "sha256:bbb"),
            rc.TagEntry("12.3.4-20261001", now - dt.timedelta(days=79), f"sha256:{live_hex}"),
            rc.TagEntry("12.3.4-20260901", now - dt.timedelta(days=109), f"sha256:{dead_hex}"),
            # SHA tags: 2 kept by floor, 3rd >14d pruned
            rc.TagEntry("sha-aaaaaaa", now - dt.timedelta(days=20), "sha256:s1"),
            rc.TagEntry("sha-bbbbbbb", now - dt.timedelta(days=21), "sha256:s2"),
            rc.TagEntry("sha-ccccccc", now - dt.timedelta(days=22), "sha256:s3"),
            # Referrers: live target kept even if old; dead target >14d pruned; dead target <14d kept
            rc.TagEntry(f"sha256-{live_hex}", now - dt.timedelta(days=90), "sha256:ref1"),
            rc.TagEntry(f"sha256-{dead_hex}", now - dt.timedelta(days=20), "sha256:ref2"),
            rc.TagEntry(f"sha256-{'3' * 64}", now - dt.timedelta(days=5), "sha256:ref3"),
        ]

        kept, pruned = rc.plan_tag_retention(entries, pol, now=now)
        self.assertIn("latest", kept)
        self.assertIn("12.3", kept)
        self.assertIn("12.3.4-20261218", kept)
        self.assertIn("12.3.4-20261201", kept)
        self.assertIn("12.3.4-20261001", kept)  # shared digest with latest!
        self.assertIn("12.3.4-20260901", pruned)
        self.assertIn("sha-aaaaaaa", kept)
        self.assertIn("sha-bbbbbbb", kept)
        self.assertIn("sha-ccccccc", pruned)
        self.assertIn(f"sha256-{live_hex}", kept)
        self.assertIn(f"sha256-{dead_hex}", pruned)
        self.assertIn(f"sha256-{'3' * 64}", kept)

    def test_resolve_images_multi_image_versions_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "versions.json"
            p.write_text(
                json.dumps(
                    {
                        "image": "dgcosenza/harbor-core",
                        "target_digests": {
                            "core": "sha256:1",
                            "portal": "sha256:2",
                            "trivy": "sha256:3",
                        },
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                rc.resolve_images_from_versions_json(p, "harbor"),
                ["harbor-core", "harbor-portal", "harbor-trivy"],
            )


if __name__ == "__main__":
    unittest.main()
