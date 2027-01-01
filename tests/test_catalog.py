"""Unit tests for the container catalog generator and publish gate."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import tempfile
from html.parser import HTMLParser
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build_catalog = load_module("build_catalog", ROOT / "scripts" / "build-catalog.py")
verify_catalog = load_module("verify_catalog", ROOT / ".github" / "scripts" / "verify-catalog.py")


class CatalogParserTests(unittest.TestCase):
    def test_parse_tracks_format(self) -> None:
        vdata = {
            "last_updated": "2026-11-26",
            "debian_version": "13.8",
            "architectures": ["linux/amd64", "linux/arm64"],
            "signed": True,
            "slsa_provenance": True,
            "tracks": {
                "11.8": {
                    "version": "11.8.10",
                    "digest": "dgcosenza/mariadb@sha256:1111",
                    "ghcr_digest": "ghcr.io/dgcosenza/mariadb@sha256:1111",
                    "sizes_mb": {"amd64": "129.0", "arm64": "455.8"},
                    "trivy_fixable_critical_high": 0,
                    "grype_fixable_critical_high": 0,
                    "unfixed_cves": ["CVE-2026-0001", "CVE-2026-0002"],
                },
                "12.3": {
                    "version": "12.3.4",
                    "digest": "dgcosenza/mariadb@sha256:2222",
                    "ghcr_digest": "ghcr.io/dgcosenza/mariadb@sha256:2222",
                    "sizes_mb": {"amd64": "130.5", "arm64": "460.6"},
                    "trivy_fixable_critical_high": 0,
                    "grype_fixable_critical_high": 0,
                    "unfixed_cves": ["CVE-2026-0002", "CVE-2026-0003"],
                },
            },
        }
        parsed = build_catalog.parse_versions(vdata, "mariadb", "dgcosenza")
        self.assertEqual(parsed["upstream_version"], "11.8.10 / 12.3.4")
        self.assertEqual(parsed["build_date"], "2026-11-26")
        self.assertEqual(parsed["image_digest"], "dgcosenza/mariadb@sha256:2222")
        self.assertEqual(parsed["ghcr_digest"], "ghcr.io/dgcosenza/mariadb@sha256:2222")
        self.assertEqual(parsed["sizes_mb"], {"amd64": "130.5", "arm64": "460.6"})
        self.assertEqual(parsed["fixable_critical_high"], 0)
        self.assertEqual(parsed["unfixed_cve_count"], 3)

    def test_render_html_multi_hub_images(self) -> None:
        item = {
            "name": "azerothcore",
            "repo_name": "azerothcore-docker",
            "repo_url": "https://github.com/dgcosenza/azerothcore-docker",
            "description": "Hardened AzerothCore WotLK images",
            "image": "dgcosenza/ac-wotlk-worldserver",
            "hub_images": [
                "ac-wotlk-worldserver",
                "ac-wotlk-authserver",
                "ac-wotlk-db-import",
            ],
            "hub_url": "https://hub.docker.com/r/dgcosenza/ac-wotlk-worldserver",
            "ghcr_ref": "ghcr.io/dgcosenza/ac-wotlk-worldserver",
            "ghcr_url": "https://github.com/dgcosenza/azerothcore-docker/pkgs/container/ac-wotlk-worldserver",
            "gitlab_ref": "registry.gitlab.com/dgcosenza/containers/ac-wotlk-worldserver",
            "gitlab_url": "https://gitlab.com/dgcosenza/containers/container_registry/13089864",
            "gitlab_urls": {
                "ac-wotlk-worldserver": "https://gitlab.com/dgcosenza/containers/container_registry/13089864",
                "ac-wotlk-authserver": "https://gitlab.com/dgcosenza/containers/container_registry/13089866",
                "ac-wotlk-db-import": "https://gitlab.com/dgcosenza/containers/container_registry/13089862",
            },
            "gitlab_digest": "registry.gitlab.com/dgcosenza/containers/ac-wotlk-worldserver@sha256:abc",
            "upstream_name": "azerothcore",
            "upstream_version": "17.0.0-dev",
            "debian_version": "13.8",
            "base_os": "Debian 13.8",
            "base_image": "debian:trixie-slim",
            "architectures": ["linux/amd64"],
            "sizes_mb": {"amd64": "199.6"},
            "packaging_license": "MIT",
            "upstream_license": "GPL-2.0-only",
            "ci_status": "success",
            "ci_url": "https://github.com/dgcosenza/azerothcore-docker/actions/runs/1",
            "ci_updated": "2026-11-27T00:00:00Z",
            "ci_run_id": 1,
            "ci_rebuild_running": False,
            "build_date": "2026-11-27",
            "image_digest": "dgcosenza/ac-wotlk-worldserver@sha256:abc",
            "ghcr_digest": "ghcr.io/dgcosenza/ac-wotlk-worldserver@sha256:abc",
            "signed": True,
            "slsa_provenance": True,
            "release_provenance": True,
            "sbom": True,
            "release_tag": "17.0.0-dev-20261127",
            "release_url": "https://github.com/dgcosenza/azerothcore-docker/releases/tag/17.0.0-dev-20261127",
            "fixable_critical_high": 0,
            "unfixed_cve_count": 13,
            "scorecard_score": 7.3,
            "scorecard_date": "2026-11-26",
            "scorecard_url": "https://scorecard.dev/viewer/?uri=github.com/dgcosenza/azerothcore-docker",
            "bestpractices_id": 17155,
            "bestpractices_level": "passing",
            "bestpractices_url": "https://www.bestpractices.dev/en/projects/17155",
            "github_stars": 2,
            "dockerhub_stars": 1,
            "dockerhub_pulls": 9945,
            "ghcr_pulls": 2878,
            "total_pulls": 12823,
        }
        catalog = {
            "owner": "dgcosenza",
            "generated_at_utc": "2026-11-27T01:00:00Z",
            "summary": {
                "total_images": 1,
                "total_hub_images": 3,
                "passing_ci": 1,
                "zero_fixable_cves": 1,
                "signed_images": 1,
                "slsa_images": 1,
                "multi_arch_images": 0,
                "best_practices_passing": 1,
                "rebuilds_running": 0,
                "github_stars": 10,
                "dockerhub_stars": 2,
                "gitlab_stars": 0,
                "total_stars": 12,
                "dockerhub_pulls": 478011,
                "ghcr_pulls": 120520,
                "total_pulls": 598531,
            },
            "images": [item],
        }
        rendered = build_catalog.render_html(catalog)
        self.assertIn("https://hub.docker.com/r/dgcosenza/ac-wotlk-worldserver", rendered)
        self.assertIn("https://hub.docker.com/r/dgcosenza/ac-wotlk-authserver", rendered)
        self.assertIn("https://hub.docker.com/r/dgcosenza/ac-wotlk-db-import", rendered)
        self.assertIn("https://github.com/dgcosenza/azerothcore-docker/pkgs/container/ac-wotlk-authserver", rendered)
        self.assertIn("https://gitlab.com/dgcosenza/containers/container_registry/13089864", rendered)
        self.assertIn("https://gitlab.com/dgcosenza/containers/container_registry/13089866", rendered)
        self.assertIn("https://gitlab.com/dgcosenza/containers/container_registry/13089862", rendered)
        self.assertIn("Hub + GHCR + GitLab", rendered)
        self.assertIn("Includes 3 images (view what each does)", rendered)
        self.assertIn("ac-wotlk-worldserver", rendered)
        self.assertIn('id="cat-filter"', rendered)
        self.assertIn('data-cat="gaming-retro"', rendered)
        self.assertIn('role="region"', rendered)
        self.assertIn("Repositories (3 Container Images)", rendered)
        self.assertIn("btn-copy", rendered)
        self.assertIn("Showing 1 of 1 repositories", rendered)
        self.assertIn('http-equiv="Content-Security-Policy"', rendered)
        self.assertIn('name="color-scheme" content="dark light"', rendered)
        self.assertIn('id="theme-toggle"', rendered)
        self.assertIn("https://catalog.fnxlabs.net.ar/og-image.png", rendered)
        self.assertIn('class="skip-link"', rendered)
        self.assertIn('class="back-to-top"', rendered)
        self.assertIn('aria-label="Back to top"', rendered)
        self.assertIn('data-oss="1"', rendered)
        self.assertIn('data-filter="oss"', rendered)
        self.assertIn("Impact &amp; Metrics", rendered)
        self.assertIn('class="eco-nav"', rendered)
        self.assertIn('href="https://www.fnxlabs.net.ar/"', rendered)
        self.assertIn('href="https://www.fnxlabs.net.ar/#contact"', rendered)
        self.assertIn('href="https://danielcosenza.com/"', rendered)
        self.assertIn('id="retention-policy"', rendered)
        self.assertIn('href="#retention-policy"', rendered)
        self.assertIn('href="retention-policy.json"', rendered)
        self.assertIn("Weekly cleanup · Sundays 03:00-06:15 UTC", rendered)
        self.assertIn("30 days", rendered)
        self.assertIn('id="commercial"', rendered)
        self.assertIn('href="#commercial"', rendered)
        self.assertIn("Commercial SLA &amp; Mirrors", rendered)
        self.assertIn("Commercial Support, Immutable Mirrors &amp; Custom Images", rendered)
        self.assertIn("Team Immutable Mirror", rendered)
        self.assertIn("Custom Hardened Image SLA", rendered)
        self.assertIn("Supply-Chain Hardening Sprint", rendered)
        self.assertIn("$99", rendered)
        self.assertIn("$450", rendered)
        self.assertIn("$2,900", rendered)
        self.assertIn("12–24 months", rendered)
        self.assertIn("&lt;48h critical CVE rebuild SLA", rendered)
        self.assertIn('href="https://www.fnxlabs.net.ar/#services"', rendered)
        self.assertIn('href="https://ko-fi.com/dgcosenza"', rendered)
        self.assertIn('href="https://www.patreon.com/cw/dgcosenza"', rendered)
        self.assertIn('href="https://www.paypal.me/dgcosenza"', rendered)
        self.assertIn("0x4B8b80F6718B3Fdf7a20B3F7884701877093EC51", rendered)
        self.assertIn('class="pay-bar"', rendered)
        self.assertIn('class="btn-copy btn-copy-addr"', rendered)
        self.assertIn('data-copy="0x4B8b80F6718B3Fdf7a20B3F7884701877093EC51"', rendered)
        self.assertIn("BNB Smart Chain (BEP20) only", rendered)
        self.assertIn("Sponsor via Ko-fi, Patreon or PayPal.Me", rendered)
        self.assertIn("Crypto (USDC · USDT · BTC (BTCB) · ADA)", rendered)
        self.assertIn('"jobTitle":"IT Professional • SysAdmin • SRE • DevSecOps • Containers • Geek • Retro Gamer"', rendered)
        self.assertIn('"https://ko-fi.com/dgcosenza"', rendered)
        self.assertIn('"https://www.patreon.com/cw/dgcosenza"', rendered)
        self.assertIn('"https://www.paypal.me/dgcosenza"', rendered)
        self.assertIn('"https://www.youtube.com/@DanielGCosenza"', rendered)
        self.assertIn('"https://x.com/dgcosenza"', rendered)
        self.assertIn('"https://www.reddit.com/user/dgcosenza/"', rendered)
        self.assertIn('"https://www.linkedin.com/in/dgcosenza"', rendered)
        self.assertIn('"https://www.instagram.com/dgcosenza/"', rendered)
        self.assertNotIn("\u2014", rendered)
        self.assertNotIn("&mdash;", rendered)
        self.assertNotIn("&#8212;", rendered)
        self.assertNotIn("\u2026", rendered)
        self.assertNotIn("&hellip;", rendered)
        self.assertNotIn("...", rendered)
        self.assertIn("mailto:support@fnxlabs.net.ar?subject=", rendered)
        self.assertIn("Pulls (Hub 478.0k · GHCR 120.5k)", rendered)
        self.assertIn("&#9733; 12 Stars (GH 10 · Hub 2 · GL 0)", rendered)
        self.assertIn("598.5k", rendered)
        self.assertIn("&#9733; 3", rendered)
        self.assertIn('title="GitHub: 2 · Docker Hub: 1"', rendered)
        self.assertNotIn("style=", rendered)
        self.assertIn('"affiliation":{"@type":"Organization","name":"FNX Labs","url":"https://www.fnxlabs.net.ar/"}', rendered)

    def test_sanitize_text_enforces_house_typography(self) -> None:
        self.assertEqual(
            build_catalog.sanitize_text("Hardened image \u2014 rootless, 0 fixable CVEs\u2026"),
            "Hardened image - rootless, 0 fixable CVEs",
        )
        self.assertEqual(build_catalog.sanitize_text("Loading..."), "Loading")

    def test_csp_and_external_assets(self) -> None:
        catalog = {
            "owner": "dgcosenza",
            "generated_at_utc": "2026-12-01T00:00:00Z",
            "summary": {
                "total_images": 0,
                "total_hub_images": 0,
                "passing_ci": 0,
                "zero_fixable_cves": 0,
                "signed_images": 0,
                "slsa_images": 0,
                "multi_arch_images": 0,
                "best_practices_passing": 0,
                "rebuilds_running": 0,
            },
            "images": [],
        }
        rendered = build_catalog.render_html(catalog)

        class _InlineBlockParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.inline_styles = 0
                self.inline_exec_scripts = 0
                self.external_scripts = []
                self.stylesheets = []

            def handle_starttag(self, tag, attrs):
                attr_map = dict(attrs)
                if tag == "style":
                    self.inline_styles += 1
                elif tag == "script":
                    if "src" in attr_map:
                        self.external_scripts.append(attr_map["src"])
                    elif attr_map.get("type") != "application/ld+json":
                        self.inline_exec_scripts += 1
                elif tag == "link" and attr_map.get("rel") == "stylesheet":
                    self.stylesheets.append(attr_map.get("href", ""))

        parser = _InlineBlockParser()
        parser.feed(rendered)
        self.assertEqual(parser.inline_styles, 0)
        self.assertEqual(parser.inline_exec_scripts, 0)
        self.assertIn("script-src 'self'", rendered)
        self.assertIn("style-src 'self'", rendered)
        self.assertNotIn("'unsafe-inline'", rendered)
        self.assertEqual(
            parser.stylesheets,
            [f"/catalog.css?v={build_catalog._asset_ver(build_catalog.CATALOG_CSS)}"],
        )
        self.assertEqual(
            parser.external_scripts,
            [
                f"/theme-init.js?v={build_catalog._asset_ver(build_catalog.THEME_INIT_JS)}",
                f"/catalog.js?v={build_catalog._asset_ver(build_catalog.CATALOG_JS)}",
            ],
        )
        self.assertIn(".lead a,.links a,footer a{text-decoration:underline;text-underline-offset:2px}", build_catalog.CATALOG_CSS)
        self.assertIn("color-scheme:dark", build_catalog.CATALOG_CSS)
        self.assertIn("fnx-theme", build_catalog.THEME_INIT_JS)
        self.assertIn("fnx-theme", build_catalog.CATALOG_JS)

        rendered_404 = build_catalog.render_404_html()
        p404 = _InlineBlockParser()
        p404.feed(rendered_404)
        self.assertEqual(p404.inline_styles, 0)
        self.assertEqual(p404.inline_exec_scripts, 0)
        self.assertIn("script-src 'self'", rendered_404)
        self.assertIn("style-src 'self'", rendered_404)
        self.assertIn('name="color-scheme" content="dark light"', rendered_404)
        self.assertEqual(
            p404.stylesheets,
            [f"/404.css?v={build_catalog._asset_ver(build_catalog.NOT_FOUND_CSS)}"],
        )
        self.assertEqual(
            p404.external_scripts,
            [
                f"/theme-init.js?v={build_catalog._asset_ver(build_catalog.THEME_INIT_JS)}",
                f"/catalog.js?v={build_catalog._asset_ver(build_catalog.CATALOG_JS)}",
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            build_catalog.write_static_assets(out)
            self.assertEqual((out / "catalog.css").read_text(encoding="utf-8"), build_catalog.CATALOG_CSS + "\n")
            self.assertEqual((out / "404.css").read_text(encoding="utf-8"), build_catalog.NOT_FOUND_CSS + "\n")
            self.assertEqual((out / "theme-init.js").read_text(encoding="utf-8"), build_catalog.THEME_INIT_JS + "\n")
            self.assertEqual((out / "catalog.js").read_text(encoding="utf-8"), build_catalog.CATALOG_JS + "\n")
            for name in ("catalog.css", "404.css", "theme-init.js", "catalog.js"):
                txt = (out / name).read_text(encoding="utf-8")
                self.assertNotIn("\u2014", txt)
                self.assertNotIn("\u2026", txt)
                self.assertNotIn("...", txt)

        self.assertTrue(build_catalog._render_favicon_ico().startswith(b"\x00\x00\x01\x00"))
        self.assertTrue(build_catalog._render_og_image_png().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_write_badges_emits_shields_endpoints(self) -> None:
        catalog = {
            "summary": {
                "total_images": 3,
                "total_hub_images": 3,
                "passing_ci": 3,
                "zero_fixable_cves": 3,
                "signed_images": 3,
                "slsa_images": 3,
                "rootless_images": 1,
                "drops_privileges_images": 1,
                "root_images": 1,
                "github_stars": 10,
                "dockerhub_stars": 2,
                "gitlab_stars": 0,
                "total_stars": 12,
                "dockerhub_pulls": 478011,
                "ghcr_pulls": 120520,
                "total_pulls": 598531,
            },
            "images": [
                {
                    "name": "dosbox",
                    "ci_status": "success",
                    "build_date": "2026-12-13",
                    "fixable_critical_high": 0,
                    "signed": True,
                    "slsa_provenance": True,
                    "sbom": True,
                    "architectures": ["linux/amd64", "linux/arm64"],
                    "base_os": "Debian 13.8 (trixie-slim)",
                    "scorecard_score": 7.3,
                    "runtime_mode": "drops-privileges",
                    "runtime_user": "non-root",
                    "github_stars": 1,
                    "dockerhub_stars": 0,
                    "dockerhub_pulls": 6345,
                    "ghcr_pulls": 2878,
                    "total_pulls": 9223,
                },
                {
                    "name": "caddy",
                    "ci_status": "success",
                    "build_date": "2026-12-13",
                    "fixable_critical_high": 0,
                    "signed": True,
                    "slsa_provenance": True,
                    "sbom": True,
                    "architectures": ["linux/amd64", "linux/arm64"],
                    "base_os": "Debian 13.8 (trixie-slim)",
                    "scorecard_score": 8.0,
                    "runtime_mode": "rootless",
                    "runtime_user": "caddy",
                },
                {
                    "name": "binfmt",
                    "ci_status": "success",
                    "build_date": "2026-12-13",
                    "fixable_critical_high": 0,
                    "signed": True,
                    "slsa_provenance": True,
                    "sbom": True,
                    "architectures": ["linux/amd64", "linux/arm64"],
                    "base_os": "scratch",
                    "scorecard_score": 7.5,
                    "runtime_mode": "root",
                    "runtime_user": "root",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            build_catalog.write_badges(out, catalog)
            cves = json.loads((out / "badges" / "dosbox" / "cves.json").read_text(encoding="utf-8"))
            self.assertEqual(cves["schemaVersion"], 1)
            self.assertEqual(cves["message"], "0 fixable CVEs")
            self.assertEqual(cves["color"], "brightgreen")
            sc = json.loads((out / "badges" / "dosbox" / "supply-chain.json").read_text(encoding="utf-8"))
            self.assertEqual(sc["message"], "Cosign + SLSA L3 + SBOM")
            rt_drop = json.loads((out / "badges" / "dosbox" / "rootless.json").read_text(encoding="utf-8"))
            self.assertEqual(rt_drop["message"], "drops privileges")
            self.assertEqual(rt_drop["color"], "007ec6")
            rt_yes = json.loads((out / "badges" / "caddy" / "rootless.json").read_text(encoding="utf-8"))
            self.assertEqual(rt_yes["message"], "yes (caddy)")
            self.assertEqual(rt_yes["color"], "brightgreen")
            rt_root = json.loads((out / "badges" / "binfmt" / "rootless.json").read_text(encoding="utf-8"))
            self.assertEqual(rt_root["message"], "no (root)")
            self.assertEqual(rt_root["color"], "fe7d37")
            cat_rt = json.loads((out / "badges" / "catalog" / "rootless.json").read_text(encoding="utf-8"))
            self.assertEqual(cat_rt["message"], "2/3 non-root (1 native)")
            cat_sum = json.loads((out / "badges" / "catalog" / "summary.json").read_text(encoding="utf-8"))
            self.assertIn("3 repos", cat_sum["message"])
            cat_ret = json.loads((out / "badges" / "catalog" / "retention.json").read_text(encoding="utf-8"))
            self.assertEqual(cat_ret["label"], "retention policy")
            self.assertIn("30d snapshots", cat_ret["message"])
            cat_stars = json.loads((out / "badges" / "catalog" / "stars.json").read_text(encoding="utf-8"))
            self.assertEqual(cat_stars["message"], "12 (GH 10 · Hub 2 · GL 0)")
            self.assertEqual(cat_stars["color"], "eab308")
            dh_stars = json.loads((out / "badges" / "catalog" / "dockerhub-stars.json").read_text(encoding="utf-8"))
            self.assertEqual(dh_stars["label"], "Docker Hub stars")
            self.assertEqual(dh_stars["message"], "2")
            dh_pulls = json.loads((out / "badges" / "catalog" / "dockerhub-pulls.json").read_text(encoding="utf-8"))
            self.assertEqual(dh_pulls["message"], "478.0k")
            ghcr_pulls = json.loads((out / "badges" / "catalog" / "ghcr-pulls.json").read_text(encoding="utf-8"))
            self.assertEqual(ghcr_pulls["label"], "GHCR pulls")
            self.assertEqual(ghcr_pulls["message"], "120.5k")
            cat_pulls = json.loads((out / "badges" / "catalog" / "pulls.json").read_text(encoding="utf-8"))
            self.assertEqual(cat_pulls["label"], "total pulls")
            self.assertEqual(cat_pulls["message"], "598.5k (Hub 478.0k · GHCR 120.5k)")
            dos_stars = json.loads((out / "badges" / "dosbox" / "stars.json").read_text(encoding="utf-8"))
            self.assertEqual(dos_stars["message"], "1")
            self.assertEqual(dos_stars["color"], "eab308")
            dos_ghcr = json.loads((out / "badges" / "dosbox" / "ghcr-pulls.json").read_text(encoding="utf-8"))
            self.assertEqual(dos_ghcr["message"], "2.9k")
            dos_pulls = json.loads((out / "badges" / "dosbox" / "pulls.json").read_text(encoding="utf-8"))
            self.assertEqual(dos_pulls["message"], "9.2k")
            cad_stars = json.loads((out / "badges" / "caddy" / "stars.json").read_text(encoding="utf-8"))
            self.assertEqual(cad_stars["message"], "0")
            self.assertEqual(cad_stars["color"], "64748b")

    def test_parse_ghcr_downloads_html(self) -> None:
        sample = (
            '<div class="tmp-pr-1">\n'
            '  <span class="d-block color-fg-muted text-small tmp-mb-1">Total downloads</span>\n'
            '  <h3 title="4,631">4.63K</h3>\n'
            '</div>'
        )
        self.assertEqual(build_catalog.parse_ghcr_downloads_html(sample), 4631)
        self.assertEqual(build_catalog.parse_ghcr_downloads_html('Total downloads</span><h3 title="0">0</h3>'), 0)
        self.assertIsNone(build_catalog.parse_ghcr_downloads_html("<html><body>No downloads here</body></html>"))

    def test_short_runtime_user(self) -> None:
        self.assertEqual(build_catalog.short_runtime_user("1000:1000"), "1000:1000")
        self.assertEqual(build_catalog.short_runtime_user("65532:65532"), "65532:65532")
        self.assertEqual(build_catalog.short_runtime_user("mysql:mysql"), "mysql")
        self.assertEqual(build_catalog.short_runtime_user("stirlingpdfuser:stirlingpdfgroup"), "stirlingpdfuser")
        self.assertEqual(build_catalog.short_runtime_user("caddy"), "caddy")

    def test_bilingual_switcher_and_i18n_parity(self) -> None:
        import re

        i18n = build_catalog.CATALOG_I18N
        self.assertEqual(set(i18n.keys()), {"en", "es"})
        en_dict = i18n["en"]
        es_dict = i18n["es"]
        self.assertEqual(set(en_dict.keys()), set(es_dict.keys()))
        self.assertGreater(len(en_dict), 80)

        placeholder_re = re.compile(r"\{[0-9]+\}")
        for key in sorted(en_dict):
            en_val = en_dict[key]
            es_val = es_dict[key]
            self.assertIsInstance(en_val, str)
            self.assertIsInstance(es_val, str)
            self.assertTrue(len(en_val) > 0, f"empty en value for {key}")
            if key != "t1Li2End":
                self.assertTrue(len(es_val) > 0, f"empty es value for {key}")
            self.assertEqual(
                sorted(placeholder_re.findall(en_val)),
                sorted(placeholder_re.findall(es_val)),
                f"placeholder mismatch for {key}",
            )
            for lang_code, val in (("en", en_val), ("es", es_val)):
                for bad in ("\u2014", "\u2015", "&mdash;", "&#8212;", "\u2026", "&hellip;", "&#8230;", "..."):
                    self.assertNotIn(bad, val, f"forbidden typography {bad!r} in {lang_code}.{key}")

        sample_item = {
            "name": "demo",
            "repo_name": "demo-docker",
            "repo_url": "https://github.com/dgcosenza/demo-docker",
            "description": "Hardened demo image",
            "image": "dgcosenza/demo",
            "hub_images": ["demo"],
            "hub_url": "https://hub.docker.com/r/dgcosenza/demo",
            "ghcr_ref": "ghcr.io/dgcosenza/demo",
            "ghcr_url": "https://github.com/dgcosenza/demo-docker/pkgs/container/demo",
            "gitlab_ref": "registry.gitlab.com/dgcosenza/containers/demo",
            "gitlab_url": "https://gitlab.com/dgcosenza/containers/container_registry/1",
            "gitlab_urls": {"demo": "https://gitlab.com/dgcosenza/containers/container_registry/1"},
            "gitlab_digest": "registry.gitlab.com/dgcosenza/containers/demo@sha256:abc",
            "upstream_name": "demo",
            "upstream_version": "1.0.0",
            "debian_version": "13.8",
            "base_os": "Debian 13.8",
            "base_image": "debian:trixie-slim",
            "architectures": ["linux/amd64", "linux/arm64"],
            "sizes_mb": {"amd64": "20.0", "arm64": "19.5"},
            "packaging_license": "MIT",
            "upstream_license": "Apache-2.0",
            "ci_status": "success",
            "ci_url": "https://github.com/dgcosenza/demo-docker/actions/runs/1",
            "ci_updated": "2026-12-01T00:00:00Z",
            "ci_run_id": 1,
            "ci_rebuild_running": True,
            "build_date": "2026-12-01",
            "image_digest": "dgcosenza/demo@sha256:abc",
            "ghcr_digest": "ghcr.io/dgcosenza/demo@sha256:abc",
            "signed": True,
            "slsa_provenance": True,
            "release_provenance": True,
            "sbom": True,
            "release_tag": "1.0.0-20261201",
            "release_url": "https://github.com/dgcosenza/demo-docker/releases/tag/1.0.0-20261201",
            "fixable_critical_high": 0,
            "unfixed_cve_count": 2,
            "scorecard_score": 8.2,
            "scorecard_date": "2026-12-01",
            "scorecard_url": "https://scorecard.dev/viewer/?uri=github.com/dgcosenza/demo-docker",
            "bestpractices_id": 100,
            "bestpractices_level": "passing",
            "bestpractices_url": "https://www.bestpractices.dev/en/projects/100",
            "runtime_mode": "rootless",
            "runtime_user": "1000:1000",
            "github_stars": 3,
            "dockerhub_stars": 1,
            "dockerhub_pulls": 1000,
            "ghcr_pulls": 500,
            "total_pulls": 1500,
        }
        catalog = {
            "owner": "dgcosenza",
            "generated_at_utc": "2026-12-01T00:00:00Z",
            "summary": {
                "total_images": 1,
                "total_hub_images": 1,
                "passing_ci": 1,
                "zero_fixable_cves": 1,
                "signed_images": 1,
                "slsa_images": 1,
                "multi_arch_images": 1,
                "best_practices_passing": 1,
                "rootless_images": 1,
                "drops_privileges_images": 0,
                "root_images": 0,
                "rebuilds_running": 1,
                "github_stars": 3,
                "dockerhub_stars": 1,
                "gitlab_stars": 0,
                "total_stars": 4,
                "dockerhub_pulls": 1000,
                "ghcr_pulls": 500,
                "total_pulls": 1500,
            },
            "images": [sample_item],
        }
        rendered = build_catalog.render_html(catalog)
        rendered_404 = build_catalog.render_404_html()

        for page_name, html_doc in (("index.html", rendered), ("404.html", rendered_404)):
            self.assertIn(
                '<nav class="lang-switcher" aria-label="Language selector" data-i18n-aria-label="langNavAria">',
                html_doc,
                page_name,
            )
            self.assertIn('aria-hidden="true" focusable="false"', html_doc, page_name)
            self.assertIn('class="lang-btn is-active" data-lang="en" aria-pressed="true"', html_doc, page_name)
            self.assertIn('class="lang-btn" data-lang="es" aria-pressed="false"', html_doc, page_name)
            self.assertNotIn("style=", html_doc, page_name)
            self.assertIsNone(re.search(r"\bon[a-z]+\s*=", html_doc, re.IGNORECASE), page_name)
            for bad in ("\u2014", "\u2015", "&mdash;", "&#8212;", "\u2026", "&hellip;", "&#8230;", "..."):
                self.assertNotIn(bad, html_doc, f"forbidden {bad!r} in {page_name}")

        i18n_attr_re = re.compile(
            r'data-i18n(?:-(?:tpl|placeholder|title|title-tpl|aria-label|aria-tpl))?="([^"]+)"'
        )
        for page_name, html_doc in (("index.html", rendered), ("404.html", rendered_404)):
            referenced = set(i18n_attr_re.findall(html_doc))
            self.assertTrue(referenced, f"no i18n keys found in {page_name}")
            missing_en = referenced - set(en_dict.keys())
            missing_es = referenced - set(es_dict.keys())
            self.assertEqual(missing_en, set(), f"missing en keys in {page_name}: {missing_en}")
            self.assertEqual(missing_es, set(), f"missing es keys in {page_name}: {missing_es}")

        self.assertIn('id="empty-row"', rendered)
        self.assertIn("fnx_lang", build_catalog.CATALOG_JS)
        self.assertIn("URLSearchParams", build_catalog.CATALOG_JS)
        self.assertIn("history.replaceState", build_catalog.CATALOG_JS)
        self.assertIn("fnx_lang", build_catalog.THEME_INIT_JS)

    def test_image_catalog_metadata_completeness_and_limits(self) -> None:
        meta = build_catalog.load_image_metadata()
        cats = meta.get("categories") or {}
        imgs = meta.get("images") or {}
        self.assertGreaterEqual(len(cats), 9)
        self.assertGreaterEqual(len(imgs), 80)
        for cat_key, cat_val in cats.items():
            self.assertIn(f"cat_{cat_key}", build_catalog.CATALOG_I18N["en"])
            self.assertIn(f"cat_{cat_key}", build_catalog.CATALOG_I18N["es"])
            self.assertTrue(cat_val.get("en") and cat_val.get("es"))
        for slug, entry in imgs.items():
            self.assertIn(entry.get("category"), cats, f"invalid category for {slug}")
            for field in ("purpose_en", "purpose_es", "github_description", "dockerhub_short"):
                val = str(entry.get(field) or "").strip()
                self.assertTrue(val, f"{slug} missing {field}")
                for bad in ("\u2014", "\u2015", "&mdash;", "\u2026", "&hellip;", "..."):
                    self.assertNotIn(bad, val, f"forbidden {bad!r} in {slug}.{field}")
            dh = str(entry["dockerhub_short"])
            self.assertLessEqual(len(dh), 100, f"{slug} dockerhub_short > 100 chars")
            self.assertLessEqual(len(dh.encode("utf-8")), 100, f"{slug} dockerhub_short > 100 bytes")
            for comp_name, cdata in (entry.get("components") or {}).items():
                for cfield in ("purpose_en", "purpose_es", "dockerhub_short"):
                    cval = str(cdata.get(cfield) or "").strip()
                    self.assertTrue(cval, f"{slug}.{comp_name} missing {cfield}")
                    for bad in ("\u2014", "\u2015", "&mdash;", "\u2026", "&hellip;", "..."):
                        self.assertNotIn(bad, cval, f"forbidden {bad!r} in {slug}.{comp_name}.{cfield}")
                cdh = str(cdata["dockerhub_short"])
                self.assertLessEqual(len(cdh), 100, f"{slug}.{comp_name} dockerhub_short > 100 chars")
                self.assertLessEqual(len(cdh.encode("utf-8")), 100, f"{slug}.{comp_name} dockerhub_short > 100 bytes")


class VerifyCatalogGateTests(unittest.TestCase):
    def _sample_catalog(self, **overrides):
        img = {
            "name": "example",
            "ci_status": "success",
            "fixable_critical_high": 0,
            "unfixed_cve_count": 5,
            "scorecard_score": 7.3,
            "bestpractices_level": "passing",
            "build_date": "2026-11-26",
            "image_digest": "dgcosenza/example@sha256:1234",
            "gitlab_url": "https://gitlab.com/dgcosenza/containers/container_registry/13089834",
            "gitlab_digest": "registry.gitlab.com/dgcosenza/containers/example@sha256:1234",
            "runtime_mode": "rootless",
            "runtime_user": "1000:1000",
            "category": "devops",
            "purpose_en": "Example hardened container image for unit testing.",
            "purpose_es": "Imagen de contenedor endurecida de ejemplo para pruebas unitarias.",
        }
        img.update(overrides)
        return {
            "summary": {"total_images": 1, "total_hub_images": 1, "passing_ci": 1, "best_practices_passing": 1},
            "images": [img],
        }

    def test_verify_accepts_complete_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "catalog.json").write_text(json.dumps(self._sample_catalog()), encoding="utf-8")
            (p / "index.html").write_text("<html><body>passing Scorecard 7.3 Best Practices: passing</body></html>", encoding="utf-8")
            self.assertEqual(verify_catalog.verify_site(p, min_images=1), [])

    def test_verify_accepts_allowlisted_new_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            cat = self._sample_catalog(name="demo", bestpractices_level="", bestpractices_url="")
            (p / "catalog.json").write_text(json.dumps(cat), encoding="utf-8")
            (p / "index.html").write_text("<html><body>passing Scorecard 7.0</body></html>", encoding="utf-8")
            with mock.patch.object(verify_catalog, "BESTPRACTICES_UNREGISTERED_ALLOWLIST", frozenset({"demo"})):
                self.assertEqual(verify_catalog.verify_site(p, min_images=1), [])

    def test_verify_rejects_unregistered_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            cat = self._sample_catalog(name="duckdns", bestpractices_level="", bestpractices_url="")
            (p / "catalog.json").write_text(json.dumps(cat), encoding="utf-8")
            (p / "index.html").write_text("<html><body>passing Scorecard 7.1</body></html>", encoding="utf-8")
            errors = verify_catalog.verify_site(p, min_images=1)
            self.assertTrue(any("Best Practices" in e for e in errors), errors)

    def test_safe_https_url_blocks_non_https_schemes(self) -> None:
        self.assertEqual(
            build_catalog._safe_https_url("https://github.com/dgcosenza/demo", "https://fallback.example"),
            "https://github.com/dgcosenza/demo",
        )
        self.assertEqual(
            build_catalog._safe_https_url("javascript:alert(1)", "https://fallback.example"),
            "https://fallback.example",
        )
        self.assertEqual(
            build_catalog._safe_https_url("http://insecure.example", "https://fallback.example"),
            "https://fallback.example",
        )

    def test_verify_rejects_em_dash_and_ellipsis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "catalog.json").write_text(json.dumps(self._sample_catalog()), encoding="utf-8")
            (p / "index.html").write_text("<html><body>Hardened \u2014 loading...</body></html>", encoding="utf-8")
            errs = verify_catalog.verify_site(p, min_images=1)
            joined = "\n".join(errs)
            self.assertIn("em dash", joined)
            self.assertIn("ellipsis", joined)

    def test_verify_rejects_na_and_missing_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "catalog.json").write_text(
                json.dumps(self._sample_catalog(scorecard_score=None, bestpractices_level="", build_date="")),
                encoding="utf-8",
            )
            (p / "index.html").write_text("<html><body>Scorecard N/A pending in progress</body></html>", encoding="utf-8")
            errs = verify_catalog.verify_site(p, min_images=1)
            joined = "\n".join(errs)
            self.assertIn("missing OpenSSF Scorecard score", joined)
            self.assertIn("missing OpenSSF Best Practices badge level", joined)
            self.assertIn("missing build_date", joined)
            self.assertIn("'N/A'", joined)
            self.assertIn("'pending'", joined)
            self.assertIn("'in progress'", joined)


if __name__ == "__main__":
    unittest.main()
