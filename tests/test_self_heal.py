"""Unit tests for the self-healing CI classifier, catalog atomic guard, and public-check."""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


self_heal = load_module("self_heal_ci", ROOT / "scripts" / "self-heal-ci.py")
build_catalog = load_module("build_catalog_guard", ROOT / "scripts" / "build-catalog.py")


class SelfHealClassifierTests(unittest.TestCase):
    def test_classifies_known_transient_failures(self) -> None:
        cases = [
            (
                "empty-steps",
                {"name": "Build amd64", "conclusion": "failure", "steps": []},
                "",
            ),
            (
                "dockerhub-cloudflare-login",
                {"name": "Publish", "conclusion": "failure", "steps": [{"name": "Log in to Docker Hub", "conclusion": "failure"}]},
                'Error response from daemon: Get "https://registry-1.docker.io/v2/": denied: <!DOCTYPE html><title>Just a moment</title>',
            ),
            (
                "ghcr-propagation-lag",
                {"name": "Build arm64", "conclusion": "failure", "steps": [{"name": "Verify pushed GHCR digest", "conclusion": "failure"}]},
                "ERROR: ghcr.io/dgcosenza/rsnapshot@sha256:41d4b491896c61288cde4d2f4677f948cde980133ca60e6f40a8713d133681cc: not found",
            ),
            (
                "github-release-502",
                {"name": "Publish", "conclusion": "failure", "steps": [{"name": "Publish signed GitHub Release", "conclusion": "failure"}]},
                "HTTP 502: Server Error (https://api.github.com/repos/dgcosenza/mariadb-docker/releases/assets/123)",
            ),
            (
                "artifact-html-502",
                {"name": "Build amd64", "conclusion": "failure", "steps": [{"name": "Upload per-arch reports", "conclusion": "failure"}]},
                'Failed to FinalizeArtifact: Failed to make request after 5 attempts: Unexpected token \'<\', "<!DOCTYPE " is not valid JSON',
            ),
            (
                "cosign-no-signatures",
                {"name": "Publish", "conclusion": "failure", "steps": [{"name": "Verify Cosign OIDC signatures", "conclusion": "failure"}]},
                "error during command execution: no signatures found",
            ),
            (
                "go-sumdb-timeout",
                {"name": "Build amd64", "conclusion": "failure", "steps": [{"name": "Build linux/amd64 image", "conclusion": "failure"}]},
                "verifying go.mod: reading https://sum.golang.org/lookup/golang.org/x/sys@v0.2.0: i/o timeout",
            ),
        ]
        for label, job, log_text in cases:
            with self.subTest(case=label):
                should_rerun, tr_reasons, non_tr_reasons = self_heal.classify_run_failure("failure", [(job, log_text)])
                self.assertTrue(should_rerun, f"{label} should classify as transient: {non_tr_reasons}")
                self.assertTrue(tr_reasons)
                self.assertEqual(non_tr_reasons, [])

    def test_never_reruns_real_security_or_quality_gates(self) -> None:
        cases = [
            (
                "trivy-real-cve",
                {"name": "Build amd64", "conclusion": "failure", "steps": [{"name": "Scan image with Trivy", "conclusion": "failure"}]},
                "Total: 1 (UNKNOWN: 0, LOW: 0, MEDIUM: 1, HIGH: 0, CRITICAL: 0)\nCVE-2026-144616",
            ),
            (
                "grype-real-cve",
                {"name": "Build amd64", "conclusion": "failure", "steps": [{"name": "Scan SPDX SBOM with Grype", "conclusion": "failure"}]},
                "[0087] ERROR discovered vulnerabilities at or above the severity threshold",
            ),
            (
                "dive-efficiency-fail",
                {"name": "Build amd64", "conclusion": "failure", "steps": [{"name": "Dive image efficiency gate", "conclusion": "failure"}]},
                "Result:FAIL [Total:3] [Passed:1] [Failed:1] [Warn:0] [Skipped:1]",
            ),
            (
                "hadolint-warning",
                {"name": "Hadolint", "conclusion": "failure", "steps": [{"name": "Lint Dockerfile (blocking on warning+)", "conclusion": "failure"}]},
                "Dockerfile:10 DL3008 warning: Pin versions in apt get install",
            ),
        ]
        for label, job, log_text in cases:
            with self.subTest(case=label):
                should_rerun, _, non_tr_reasons = self_heal.classify_run_failure("failure", [(job, log_text)])
                self.assertFalse(should_rerun, f"{label} must NOT be auto-rerun")
                self.assertTrue(non_tr_reasons)

    def test_mixed_transient_and_real_cve_fails_closed(self) -> None:
        jobs = [
            (
                {"name": "Build arm64", "conclusion": "failure", "steps": []},
                "",
            ),
            (
                {"name": "Build amd64", "conclusion": "failure", "steps": [{"name": "Scan image with Trivy", "conclusion": "failure"}]},
                "Total: 2 (UNKNOWN: 0, LOW: 0, MEDIUM: 0, HIGH: 2, CRITICAL: 0)",
            ),
        ]
        should_rerun, tr, non_tr = self_heal.classify_run_failure("failure", jobs)
        self.assertFalse(should_rerun)
        self.assertEqual(len(tr), 1)
        self.assertEqual(len(non_tr), 1)


    def test_redirect_handler_strips_auth_on_prefix_spoof_host(self) -> None:
        import urllib.request

        self.assertTrue(self_heal._is_github_api_url("https://api.github.com/repos/dgcosenza/demo"))
        self.assertFalse(self_heal._is_github_api_url("https://api.github.com.evil.example/steal"))
        self.assertFalse(self_heal._is_github_api_url("http://api.github.com/downgrade"))
        handler = self_heal._StripAuthOnCrossHostRedirect()
        req = urllib.request.Request(
            "https://api.github.com/repos/dgcosenza/demo/actions/jobs/1/logs",
            headers={"Authorization": "Bearer secret-tok"},
        )
        redirected = handler.redirect_request(
            req, None, 302, "Found", {}, "https://api.github.com.evil.example/logs"
        )
        self.assertIsNotNone(redirected)
        self.assertNotIn("Authorization", redirected.headers)
        self.assertNotIn("Authorization", redirected.unredirected_hdrs)

    def test_rate_limit_403_and_retry_after_detection(self) -> None:
        import email.message
        import urllib.error

        hdrs = email.message.Message()
        hdrs["X-RateLimit-Remaining"] = "0"
        hdrs["Retry-After"] = "7"
        exc = urllib.error.HTTPError("https://api.github.com/x", 403, "Forbidden", hdrs, None)
        self.assertTrue(self_heal._is_retryable_http_error(exc))
        self.assertEqual(self_heal._retry_delay_seconds(exc, 0), 7.0)

        hdrs_perm = email.message.Message()
        exc_perm = urllib.error.HTTPError("https://api.github.com/x", 403, "Forbidden", hdrs_perm, None)
        self.assertFalse(self_heal._is_retryable_http_error(exc_perm))


class CatalogAtomicGuardTests(unittest.TestCase):
    def test_rejects_empty_or_degraded_catalog(self) -> None:
        prev = {f"repo-{i}-docker": {"name": f"repo-{i}"} for i in range(67)}
        self.assertTrue(build_catalog.validate_catalog_completeness([], previous=prev, min_repos=67))
        partial = [{"name": f"repo-{i}"} for i in range(60)]
        errs = build_catalog.validate_catalog_completeness(partial, previous=prev, min_repos=67)
        self.assertEqual(len(errs), 2)
        full = [{"name": f"repo-{i}"} for i in range(67)]
        self.assertEqual(build_catalog.validate_catalog_completeness(full, previous=prev, min_repos=67), [])

    def test_list_docker_repos_raises_on_api_failure(self) -> None:
        with mock.patch.object(build_catalog, "http_get_json", return_value=None):
            with self.assertRaises(RuntimeError):
                build_catalog.list_docker_repos("dgcosenza", None)


class PublicCheckDependabotTests(unittest.TestCase):
    def test_dependabot_quoted_commit_body_does_not_false_positive(self) -> None:
        script = ROOT / ".github" / "scripts" / "public-check.sh"
        env = os.environ.copy()
        env["PR_AUTHOR"] = "dependabot[bot]"
        env["PR_TITLE"] = "chore(deps): bump dgcosenza/dgcosenza.github.io reusable workflow"
        sample_private = "192." + "168." + "10.25"
        env["PR_TEXT"] = (
            "chore(deps): bump workflow\n"
            "<details><summary>Commits</summary><ul>"
            f"<li>feat: quote {sample_private} in upstream commit log</li>"
            "</ul></details>"
        )
        proc = subprocess.run([str(script)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_human_pr_body_still_blocks_forbidden_domain(self) -> None:
        script = ROOT / ".github" / "scripts" / "public-check.sh"
        env = os.environ.copy()
        env["PR_AUTHOR"] = "someone"
        env["PR_TITLE"] = "docs: update"
        sample_private = "192." + "168." + "10.25"
        env["PR_TEXT"] = f"docs: update mentioning {sample_private}"
        proc = subprocess.run([str(script)], cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
