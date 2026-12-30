"""Regression tests for parser crashes found while introducing Atheris fuzzing."""
from __future__ import annotations

import importlib.util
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


build_catalog = load_module("build_catalog_fuzz_regressions", ROOT / "scripts" / "build-catalog.py")
verify_catalog = load_module("verify_catalog_fuzz_regressions", ROOT / ".github" / "scripts" / "verify-catalog.py")
cleanup = load_module("registry_cleanup_fuzz_regressions", ROOT / "scripts" / "registry-cleanup.py")
self_heal = load_module("self_heal_fuzz_regressions", ROOT / "scripts" / "self-heal-ci.py")


class ParserHardeningTests(unittest.TestCase):
    def test_parse_versions_rejects_malformed_untrusted_fields(self) -> None:
        parsed = build_catalog.parse_versions(
            {
                "components": ["not-a-map"],
                "architectures": "amd64",
                "sizes_mb": ["12"],
                "target_digests": ["sha256:abc"],
                "fixable_critical_high": "nope",
                "unfixed_cves": "CVE-2026-0001",
            },
            "demo",
            "dgcosenza",
        )
        self.assertEqual(parsed["base_os"], "")
        self.assertEqual(parsed["architectures"], [])
        self.assertEqual(parsed["sizes_mb"], {})
        self.assertEqual(parsed["target_digests"], {})
        self.assertEqual(parsed["fixable_critical_high"], 0)
        self.assertEqual(parsed["unfixed_cve_count"], 0)

        tracks = build_catalog.parse_versions(
            {"tracks": {"11.8": {"trivy_fixable_critical_high": "abc", "unfixed_cves": "CVE"}}},
            "mariadb",
            "dgcosenza",
        )
        self.assertEqual(tracks["fixable_critical_high"], 0)
        self.assertEqual(tracks["unfixed_cve_count"], 0)

    def test_safe_https_url_rejects_whitespace_and_controls(self) -> None:
        fallback = "https://fallback.example"
        self.assertEqual(build_catalog._safe_https_url("https://x.com/\nfoo", fallback), fallback)
        self.assertEqual(build_catalog._safe_https_url("https://x.com/\tfoo", fallback), fallback)
        self.assertEqual(build_catalog._safe_https_url("//]///", fallback), fallback)
        self.assertEqual(build_catalog._safe_https_url("https://[invalid", fallback), fallback)
        self.assertEqual(
            build_catalog._safe_https_url("https://github.com/dgcosenza/demo", fallback),
            "https://github.com/dgcosenza/demo",
        )

    def test_ghcr_downloads_parser_rejects_comma_only_title(self) -> None:
        html = 'Total downloads</span><h3 title=",,,">0</h3>'
        self.assertIsNone(build_catalog.parse_ghcr_downloads_html(html))
        self.assertEqual(
            build_catalog.parse_ghcr_downloads_html('Total downloads</span><h3 title="4,631">4.63K</h3>'),
            4631,
        )

    def test_verify_site_fails_closed_on_non_object_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site = pathlib.Path(tmp)
            (site / "catalog.json").write_text("[]", encoding="utf-8")
            (site / "index.html").write_text("<html><body>ok</body></html>", encoding="utf-8")
            errors = verify_catalog.verify_site(site, min_images=1)
            self.assertTrue(any("JSON object" in err for err in errors), errors)

            (site / "catalog.json").write_text('{"images":[null]}', encoding="utf-8")
            errors = verify_catalog.verify_site(site, min_images=1)
            self.assertTrue(any("non-object image" in err for err in errors), errors)

            (site / "catalog.json").write_text("{", encoding="utf-8")
            errors = verify_catalog.verify_site(site, min_images=1)
            self.assertTrue(any("invalid JSON" in err for err in errors), errors)

    def test_retention_and_self_heal_tolerate_malformed_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            versions = pathlib.Path(tmp) / "versions.json"
            versions.write_text("[]", encoding="utf-8")
            self.assertEqual(cleanup.resolve_images_from_versions_json(versions, "demo"), ["demo"])
            versions.write_text("null", encoding="utf-8")
            self.assertEqual(cleanup.resolve_images_from_versions_json(versions, "demo"), ["demo"])

            policy = pathlib.Path(tmp) / "policy.json"
            policy.write_text('{"rules":{"daily_dated_snapshots":{"max_age_days":"nope"}}}', encoding="utf-8")
            loaded = cleanup.RetentionPolicy.from_file(policy)
            self.assertEqual(loaded.dated_max_age_days, 30)

        transient, reason = self_heal.classify_job_failure({"steps": "bad"}, "log")
        self.assertIsInstance(transient, bool)
        self.assertIsInstance(reason, str)
        transient, reason = self_heal.classify_job_failure({"steps": [None, {"conclusion": "failure"}]}, "log")
        self.assertIsInstance(transient, bool)
        rerun, _, non_transient = self_heal.classify_run_failure("failure", [("bad-job", "log")])
        self.assertFalse(rerun)
        self.assertTrue(non_transient)


if __name__ == "__main__":
    unittest.main()
