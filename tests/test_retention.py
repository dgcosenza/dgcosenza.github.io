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


class GhcrAttachmentProtectionTests(unittest.TestCase):
    def _make_version(self, vid: int, digest: str, tags: list[str], age_days: int, now: dt.datetime) -> dict:
        ts = (now - dt.timedelta(days=age_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "id": vid,
            "name": digest,
            "created_at": ts,
            "updated_at": ts,
            "metadata": {"package_type": "container", "container": {"tags": tags}},
        }

    def test_protects_fallback_tag_bundles_for_index_and_arches(self) -> None:
        """Regression test for dosbox 0.74-3-20261204: untagged Sigstore bundles >=14d must be kept."""
        now = dt.datetime(2026, 12, 20, 9, 27, tzinfo=dt.timezone.utc)
        pol = rc.RetentionPolicy()

        idx_hex = "a" * 64
        amd_hex = "b" * 64
        arm_hex = "c" * 64
        idx_dig, amd_dig, arm_dig = f"sha256:{idx_hex}", f"sha256:{amd_hex}", f"sha256:{arm_hex}"

        fb_idx_dig = "sha256:" + "1" * 64
        fb_amd_dig = "sha256:" + "2" * 64
        fb_arm_dig = "sha256:" + "3" * 64

        b_idx_sig = "sha256:" + "d" * 64
        b_idx_slsa = "sha256:" + "e" * 64
        b_amd_sig = "sha256:" + "4" * 64
        b_amd_spdx = "sha256:" + "5" * 64
        b_arm_cdx = "sha256:" + "6" * 64
        orphan_untagged = "sha256:" + "9" * 64

        versions = [
            self._make_version(100, idx_dig, ["0.74-3-20261204"], 16, now),
            self._make_version(101, amd_dig, [], 16, now),
            self._make_version(102, arm_dig, [], 16, now),
            self._make_version(200, fb_idx_dig, [f"sha256-{idx_hex}"], 16, now),
            self._make_version(201, fb_amd_dig, [f"sha256-{amd_hex}"], 16, now),
            self._make_version(202, fb_arm_dig, [f"sha256-{arm_hex}"], 16, now),
            # Untagged Sigstore bundles (16d >= 14d) referenced ONLY via the fallback indexes above
            self._make_version(300, b_idx_sig, [], 16, now),
            self._make_version(301, b_idx_slsa, [], 16, now),
            self._make_version(302, b_amd_sig, [], 16, now),
            self._make_version(303, b_amd_spdx, [], 16, now),
            self._make_version(304, b_arm_cdx, [], 16, now),
            # Truly orphaned untagged manifest (20d >= 14d)
            self._make_version(999, orphan_untagged, [], 20, now),
        ]

        manifests = {
            idx_dig: {
                "manifests": [
                    {"digest": amd_dig, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                    {"digest": arm_dig, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                ]
            },
            amd_dig: {"mediaType": "application/vnd.oci.image.manifest.v1+json"},
            arm_dig: {"mediaType": "application/vnd.oci.image.manifest.v1+json"},
            fb_idx_dig: {
                "manifests": [
                    {"digest": b_idx_sig, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                    {"digest": b_idx_slsa, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                ]
            },
            fb_amd_dig: {
                "manifests": [
                    {"digest": b_amd_sig, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                    {"digest": b_amd_spdx, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                ]
            },
            fb_arm_dig: {
                "manifests": [
                    {"digest": b_arm_cdx, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                ]
            },
        }

        deleted_urls: list[str] = []

        def fake_http(url: str, method: str = "GET", headers=None, data=None, timeout=30, attempts=3):
            if url.startswith(f"{rc.GITHUB_API}/users/dgcosenza/packages/container/dosbox/versions") and method == "GET":
                return 200, {}, json.dumps(versions).encode()
            if method == "DELETE":
                deleted_urls.append(url)
                return 204, {}, b""
            if url.startswith(f"{rc.GHCR_API}/token"):
                return 200, {}, json.dumps({"token": "pull-tok"}).encode()
            if "/referrers/" in url:
                return 404, {}, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'
            if "/manifests/" in url:
                ref = url.rsplit("/manifests/", 1)[1]
                if ref in manifests:
                    return 200, {"Docker-Content-Digest": ref}, json.dumps(manifests[ref]).encode()
                return 404, {}, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        orig_http = rc.http_request
        rc.http_request = fake_http
        try:
            plan, deleted = rc.cleanup_ghcr("dgcosenza", "dosbox", "gh-tok", pol, apply=True, now=now)
        finally:
            rc.http_request = orig_http

        self.assertEqual(plan.attachments_protected, 5)
        self.assertEqual(deleted, 1)
        self.assertEqual(len(deleted_urls), 1)
        self.assertTrue(deleted_urls[0].endswith("/versions/999"))

    def test_protects_native_oci_referrers_with_pagination_and_nested_index(self) -> None:
        now = dt.datetime(2026, 12, 20, 9, 27, tzinfo=dt.timezone.utc)
        pol = rc.RetentionPolicy()

        idx_dig = "sha256:" + "a" * 64
        ref1 = "sha256:" + "1" * 64
        ref_nested_idx = "sha256:" + "2" * 64
        ref_nested_leaf = "sha256:" + "3" * 64
        orphan = "sha256:" + "f" * 64

        versions = [
            self._make_version(10, idx_dig, ["latest"], 30, now),
            self._make_version(11, ref1, [], 30, now),
            self._make_version(12, ref_nested_idx, [], 30, now),
            self._make_version(13, ref_nested_leaf, [], 30, now),
            self._make_version(14, orphan, [], 30, now),
        ]

        deleted_urls: list[str] = []

        def fake_http(url: str, method: str = "GET", headers=None, data=None, timeout=30, attempts=3):
            if url.startswith(f"{rc.GITHUB_API}/users/") and method == "GET":
                return 200, {}, json.dumps(versions).encode()
            if method == "DELETE":
                deleted_urls.append(url)
                return 204, {}, b""
            if url.startswith(f"{rc.GHCR_API}/token"):
                return 200, {}, json.dumps({"token": "pull-tok"}).encode()
            if url.endswith(f"/referrers/{idx_dig}"):
                body = {"manifests": [{"digest": ref1, "mediaType": "application/vnd.oci.image.manifest.v1+json"}]}
                return 200, {"Link": f'</v2/dgcosenza/demo/referrers/{idx_dig}?page=2>; rel="next"'}, json.dumps(body).encode()
            if url.endswith(f"/referrers/{idx_dig}?page=2"):
                body = {"manifests": [{"digest": ref_nested_idx, "mediaType": "application/vnd.oci.image.index.v1+json"}]}
                return 200, {}, json.dumps(body).encode()
            if "/manifests/" in url:
                ref = url.rsplit("/manifests/", 1)[1]
                if ref == idx_dig:
                    return 200, {"Docker-Content-Digest": idx_dig}, json.dumps({}).encode()
                if ref == ref_nested_idx:
                    body = {"manifests": [{"digest": ref_nested_leaf, "mediaType": "application/vnd.oci.image.manifest.v1+json"}]}
                    return 200, {"Docker-Content-Digest": ref_nested_idx}, json.dumps(body).encode()
                return 404, {}, b""
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        orig_http = rc.http_request
        rc.http_request = fake_http
        try:
            plan, deleted = rc.cleanup_ghcr("dgcosenza", "demo", "gh-tok", pol, apply=True, now=now)
        finally:
            rc.http_request = orig_http

        self.assertEqual(plan.attachments_protected, 3)
        self.assertEqual(deleted, 1)
        self.assertEqual(len(deleted_urls), 1)
        self.assertTrue(deleted_urls[0].endswith("/versions/14"))

    def test_fail_closed_on_native_referrers_500_or_fallback_error(self) -> None:
        now = dt.datetime(2026, 12, 20, 9, 27, tzinfo=dt.timezone.utc)
        pol = rc.RetentionPolicy()
        idx_dig = "sha256:" + "a" * 64
        untagged = "sha256:" + "b" * 64
        versions = [
            self._make_version(10, idx_dig, ["latest"], 30, now),
            self._make_version(11, untagged, [], 30, now),
        ]
        deleted_urls: list[str] = []

        def fake_http(url: str, method: str = "GET", headers=None, data=None, timeout=30, attempts=3):
            if url.startswith(f"{rc.GITHUB_API}/users/") and method == "GET":
                return 200, {}, json.dumps(versions).encode()
            if method == "DELETE":
                deleted_urls.append(url)
                return 204, {}, b""
            if url.startswith(f"{rc.GHCR_API}/token"):
                return 200, {}, json.dumps({"token": "pull-tok"}).encode()
            if "/referrers/" in url:
                return 500, {}, b"internal error"
            if "/manifests/" in url:
                ref = url.rsplit("/manifests/", 1)[1]
                if ref == idx_dig:
                    return 200, {}, json.dumps({}).encode()
                return 404, {}, b""
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        orig_http = rc.http_request
        rc.http_request = fake_http
        try:
            plan, deleted = rc.cleanup_ghcr("dgcosenza", "demo", "gh-tok", pol, apply=True, now=now)
        finally:
            rc.http_request = orig_http

        self.assertEqual(deleted, 0)
        self.assertEqual(deleted_urls, [])
        self.assertEqual(plan.prune, [])

    def test_restore_missing_attachments_only_restores_exact_referenced_bundles(self) -> None:
        now = dt.datetime(2026, 12, 21, 12, 0, tzinfo=dt.timezone.utc)
        pol = rc.RetentionPolicy()
        idx_hex = "a" * 64
        idx_dig = f"sha256:{idx_hex}"
        fb_dig = "sha256:" + "1" * 64
        missing_sig = "sha256:" + "c" * 64
        missing_slsa = "sha256:" + "d" * 64
        unrelated_del = "sha256:" + "e" * 64

        active_versions = [
            self._make_version(100, idx_dig, ["0.74-3-20261204"], 17, now),
            self._make_version(200, fb_dig, [f"sha256-{idx_hex}"], 17, now),
        ]
        deleted_versions = [
            {**self._make_version(501, missing_sig, [], 17, now), "deleted_at": "2026-12-20T09:27:19Z"},
            {**self._make_version(502, missing_slsa, [], 17, now), "deleted_at": "2026-12-20T09:27:19Z"},
            {**self._make_version(599, unrelated_del, [], 45, now), "deleted_at": "2026-12-20T09:27:19Z"},
        ]

        restored_vids: list[str] = []
        restored_set: set[str] = set()

        def fake_http(url: str, method: str = "GET", headers=None, data=None, timeout=30, attempts=3):
            if "state=deleted" in url and method == "GET":
                return 200, {}, json.dumps(deleted_versions).encode()
            if url.startswith(f"{rc.GITHUB_API}/users/") and method == "GET":
                return 200, {}, json.dumps(active_versions).encode()
            if method == "POST" and url.endswith("/restore"):
                vid = url.rsplit("/versions/", 1)[1].split("/", 1)[0]
                restored_vids.append(vid)
                for dv in deleted_versions:
                    if str(dv["id"]) == vid:
                        restored_set.add(dv["name"])
                return 204, {}, b""
            if method == "DELETE":
                raise AssertionError("DELETE must never be called during restore_only=True")
            if url.startswith(f"{rc.GHCR_API}/token"):
                return 200, {}, json.dumps({"token": "pull-tok"}).encode()
            if "/referrers/" in url:
                return 404, {}, b""
            if "/manifests/" in url:
                ref = url.rsplit("/manifests/", 1)[1]
                if method == "HEAD":
                    return (200, {}, b"") if ref in restored_set else (404, {}, b"")
                if ref == idx_dig:
                    return 200, {"Docker-Content-Digest": idx_dig}, json.dumps({}).encode()
                if ref == fb_dig:
                    body = {
                        "manifests": [
                            {"digest": missing_sig, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                            {"digest": missing_slsa, "mediaType": "application/vnd.oci.image.manifest.v1+json"},
                        ]
                    }
                    return 200, {"Docker-Content-Digest": fb_dig}, json.dumps(body).encode()
                return 404, {}, b""
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        orig_http = rc.http_request
        rc.http_request = fake_http
        try:
            # First dry-run: zero restores
            plan_dry, del_dry = rc.cleanup_ghcr(
                "dgcosenza", "dosbox", "gh-tok", pol, apply=False, now=now,
                restore_missing_attachments=True, restore_only=True,
            )
            self.assertEqual(plan_dry.attachments_missing, 2)
            self.assertEqual(plan_dry.attachments_restored, 0)
            self.assertEqual(del_dry, 0)
            self.assertEqual(restored_vids, [])

            # Now apply restore_only: restores ONLY 501 and 502 (never 599!)
            plan_app, del_app = rc.cleanup_ghcr(
                "dgcosenza", "dosbox", "gh-tok", pol, apply=True, now=now,
                restore_missing_attachments=True, restore_only=True,
            )
        finally:
            rc.http_request = orig_http

        self.assertEqual(plan_app.attachments_missing, 2)
        self.assertEqual(plan_app.attachments_restored, 2)
        self.assertEqual(del_app, 0)
        self.assertEqual(sorted(restored_vids), ["501", "502"])

    def test_rejects_cross_origin_pagination_link_for_referrers_and_dockerhub(self) -> None:
        idx_dig = "sha256:" + "a" * 64

        def fake_http(url: str, method: str = "GET", headers=None, data=None, timeout=30, attempts=3):
            if url.startswith(f"{rc.GHCR_API}/token"):
                return 200, {}, json.dumps({"token": "pull-tok"}).encode()
            if "/referrers/" in url:
                return 200, {"Link": '<https://evil.example/steal>; rel="next"'}, json.dumps({"manifests": []}).encode()
            if url.startswith(f"{rc.DOCKERHUB_API}/repositories/"):
                return 200, {}, json.dumps({"results": [], "next": "https://evil.example/steal"}).encode()
            raise AssertionError(f"Unexpected HTTP {method} {url}")

        orig_http = rc.http_request
        rc.http_request = fake_http
        try:
            self.assertIsNone(rc.fetch_ghcr_native_referrers("dgcosenza", "demo", idx_dig))
            plan, deleted, _ = rc.cleanup_dockerhub(
                "dgcosenza", "demo", "jwt-tok", rc.RetentionPolicy(), apply=False,
                now=dt.datetime(2026, 12, 21, 12, 0, tzinfo=dt.timezone.utc),
            )
            self.assertEqual(deleted, 0)
            self.assertIn("cross-origin", plan.skipped_reason)
        finally:
            rc.http_request = orig_http


if __name__ == "__main__":
    unittest.main()
