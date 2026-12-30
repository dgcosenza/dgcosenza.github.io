#!/usr/bin/env python3
"""Self-healing GitHub Actions CI classifier and reconciler.

Maintainer: Daniel G. Cosenza from FNX Labs.

Supports two execution modes:
  1. single-run: triggered per repository via workflow_run after daily.yml finishes.
     - Auto-reruns failed jobs (up to 2 automatic reruns, max run_attempt 3) ONLY when
       every failed job matches a known transient infrastructure signature.
     - Opens/updates a ci-failure alert issue ONLY on genuine persistent or non-transient
       failures.
     - Auto-closes any stale open ci-failure issue when the run succeeds.
  2. reconcile-all: scheduled catalog-wide reconciler across all public *-docker repos
     plus the catalog repository itself.
     - Detects transient daily.yml failures with < 2 reruns and triggers rerun-failed-jobs
       when the configured token has write scope (or reports deferred status when running
       under a repository-scoped token while per-repo workflow_run handles reruns).
     - Closes stale open ci-failure issues on repositories whose latest daily.yml passed.
     - Auto-heals transient pages.yml and mirror-sync.yml failures in the catalog repo.

Zero external dependencies (Python 3 standard library only).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API_BASE = "https://api.github.com"
USER_AGENT = "dgcosenza-ci-self-heal/1.0"
BACKOFF_SECONDS = (5, 15, 30)
MAX_RUN_ATTEMPT_FOR_RERUN = 2  # run_attempt 1 -> rerun (2), run_attempt 2 -> rerun (3), >=3 stop
FINAL_CONCLUSIONS = {"success", "failure", "timed_out", "startup_failure", "action_required"}

# Definitive non-transient failure signatures that MUST NOT be auto-rerun.
NON_TRANSIENT_LOG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("trivy-fixable-cve", re.compile(r"Total:\s*[1-9]\d*\s*\(UNKNOWN:", re.IGNORECASE)),
    ("grype-fixable-cve", re.compile(r"discovered vulnerabilities at or above the severity threshold", re.IGNORECASE)),
    ("dive-efficiency-gate", re.compile(r"Result:FAIL\s+\[Total:", re.IGNORECASE)),
    ("public-check-failure", re.compile(r"Forbidden deployment-specific|Pull request title/body contains forbidden|Commit message contains forbidden", re.IGNORECASE)),
    ("gitleaks-secret-finding", re.compile(r"leaks found:\s*[1-9]", re.IGNORECASE)),
    ("hadolint-lint-failure", re.compile(r"\bDL[0-9]{4}\b.*(?:warning|error)", re.IGNORECASE)),
]

NON_TRANSIENT_STEP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hadolint-step", re.compile(r"Lint Dockerfile", re.IGNORECASE)),
    ("gitleaks-step", re.compile(r"Scan git history for secrets|Run Gitleaks", re.IGNORECASE)),
    ("public-check-step", re.compile(r"public-content|Public content check", re.IGNORECASE)),
]

# Known transient infrastructure / network / registry / Sigstore / runner signatures.
TRANSIENT_LOG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("cloudflare-challenge", re.compile(r"<title>Just a moment|error code:\s*1010|cf-ray", re.IGNORECASE)),
    ("http-429-rate-limit", re.compile(r"\b429\b.*Too Many Requests|TOOMANYREQUESTS|API rate limit exceeded|secondary rate limit|HTTP Error 429", re.IGNORECASE)),
    ("http-5xx-gateway", re.compile(r"HTTP\s+50[0234]\b|HTTP Error 50[0234]|status code 50[0234]|500 Internal Server Error|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|received unexpected HTTP status:\s*5\d\d", re.IGNORECASE)),
    ("github-artifact-html-error", re.compile(r"Failed to FinalizeArtifact|Unexpected token '<', \"<!DOCTYPE", re.IGNORECASE)),
    ("registry-propagation-or-auth-blip", re.compile(r"ghcr\.io/[^\s]+@sha256:[0-9a-f]+:\s*not found|MANIFEST_UNKNOWN|BLOB_UNKNOWN|Error response from daemon:.*(?:denied|TLS handshake|i/o timeout|unexpected EOF|50[0234])", re.IGNORECASE)),
    ("cosign-sigstore-blip", re.compile(r"no signatures found|cosign attempt \d+ failed|fulcio|rekor|tlog|error signing|sigstore.*timeout|oidc.*token", re.IGNORECASE)),
    ("crane-mirror-blip", re.compile(r"registry\.gitlab\.com.*(?:50[0234]|timeout|EOF|reset|UNAUTHORIZED)|crane.*(?:timeout|EOF|reset|50[0234])", re.IGNORECASE)),
    ("buildkit-or-upstream-net-timeout", re.compile(r"mirror\.gcr\.io.*(?:timeout|EOF|50[0234]|context deadline)|reading https://sum\.golang\.org|TLS handshake timeout|i/o timeout|connection reset by peer|unexpected EOF|Temporary failure resolving|Could not resolve|Hash Sum mismatch|Failed to fetch|context deadline exceeded", re.IGNORECASE)),
    ("scanner-db-download-blip", re.compile(r"failed to download vulnerability DB|unable to load vulnerability database|failed to update.*vulnerability.*db", re.IGNORECASE)),
    ("runner-or-action-download-blip", re.compile(r"The runner has received a shutdown signal|The hosted runner.*lost communication|unable to connect to the remote server", re.IGNORECASE)),
]


def _is_github_api_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and (parsed.hostname or "").lower() == "api.github.com" and parsed.port in (None, 443)


class _StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req and not _is_github_api_url(newurl):
            new_req.headers.pop("Authorization", None)
            new_req.unredirected_hdrs.pop("Authorization", None)
        return new_req


_OPENER = urllib.request.build_opener(_StripAuthOnCrossHostRedirect())


def _is_retryable_http_error(exc: urllib.error.HTTPError) -> bool:
    if exc.code in (429, 500, 502, 503, 504):
        return True
    if exc.code == 403 and exc.headers:
        if exc.headers.get("Retry-After") is not None:
            return True
        if str(exc.headers.get("X-RateLimit-Remaining", "")).strip() == "0":
            return True
    return False


def _retry_delay_seconds(exc: urllib.error.HTTPError, attempt: int) -> float:
    default_delay = float(BACKOFF_SECONDS[min(attempt, len(BACKOFF_SECONDS) - 1)])
    if exc.headers:
        ra = exc.headers.get("Retry-After")
        if ra is not None:
            try:
                return max(1.0, min(60.0, float(ra.strip())))
            except ValueError:
                pass
        if str(exc.headers.get("X-RateLimit-Remaining", "")).strip() == "0":
            reset = exc.headers.get("X-RateLimit-Reset")
            if reset is not None:
                try:
                    delta = float(reset.strip()) - time.time() + 1.0
                    if delta > 0:
                        return max(1.0, min(60.0, delta))
                except ValueError:
                    pass
    return default_delay


def gh_request(
    path_or_url: str,
    token: str | None,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    expect_text: bool = False,
    timeout: int = 30,
) -> tuple[int, Any]:
    url = path_or_url if path_or_url.startswith("https://") else f"{API_BASE}{path_or_url}"
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    last_status = 0
    for attempt in range(len(BACKOFF_SECONDS) + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                raw = resp.read()
                if expect_text:
                    return resp.status, raw.decode("utf-8", errors="replace")
                if not raw:
                    return resp.status, None
                return resp.status, json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last_status = exc.code
            raw = exc.read()
            if _is_retryable_http_error(exc) and attempt < len(BACKOFF_SECONDS):
                time.sleep(_retry_delay_seconds(exc, attempt))
                continue
            if expect_text:
                return exc.code, raw.decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(raw.decode("utf-8")) if raw else None
            except Exception:
                return exc.code, raw.decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < len(BACKOFF_SECONDS):
                time.sleep(BACKOFF_SECONDS[attempt])
                continue
            return last_status, None
    return last_status, None


def classify_job_failure(job: dict[str, Any], log_text: str) -> tuple[bool, str]:
    """Classify a single failed job as (is_transient, reason)."""
    if not isinstance(job, dict):
        return False, "non-object-job"
    log_text = str(log_text or "")
    conclusion = str(job.get("conclusion") or "")
    steps = job.get("steps") or []
    if not isinstance(steps, list):
        steps = []
    failed_steps = [
        str(s.get("name") or "")
        for s in steps
        if isinstance(s, dict) and s.get("conclusion") in ("failure", "timed_out")
    ]
    steps_joined = " | ".join(failed_steps)

    # Empty steps or runner startup/timeout failure is always transient.
    if len(steps) == 0:
        return True, "runner-provisioning-empty-steps"
    if conclusion in ("timed_out", "startup_failure"):
        return True, f"job-{conclusion}"

    # Check explicit transient patterns first when the step itself is Trivy/Grype DB download.
    for label, pat in TRANSIENT_LOG_PATTERNS:
        if label == "scanner-db-download-blip" and pat.search(log_text):
            return True, label

    # Check definitive non-transient security/lint/quality gates first.
    for label, pat in NON_TRANSIENT_LOG_PATTERNS:
        if pat.search(log_text):
            return False, label

    for label, pat in NON_TRANSIENT_STEP_PATTERNS:
        if pat.search(steps_joined):
            # Only treat as transient if a clear network/HTTP download failure hit tool install.
            if not re.search(r"curl:.*(?:50[0234]|timeout|reset|Could not resolve)|HTTP Error 50[0234]", log_text, re.IGNORECASE):
                return False, label

    # Check transient signatures in logs.
    for label, pat in TRANSIENT_LOG_PATTERNS:
        if pat.search(log_text):
            return True, label

    return False, f"non-transient ({steps_joined or job.get('name') or 'unknown'})"


def classify_run_failure(
    run_conclusion: str,
    failed_jobs_with_logs: list[tuple[dict[str, Any], str]],
) -> tuple[bool, list[str], list[str]]:
    """Classify an entire workflow run.

    Returns (should_rerun_as_transient, transient_reasons, non_transient_reasons).
    Fail-closed: returns True ONLY if at least one failed job exists (or run timed_out/startup_failure)
    AND zero failed jobs are non-transient.
    """
    if run_conclusion in ("timed_out", "startup_failure") and not failed_jobs_with_logs:
        return True, [f"run-{run_conclusion}"], []
    if not failed_jobs_with_logs:
        return False, [], ["no-failed-jobs-found"]

    transient_reasons: list[str] = []
    non_transient_reasons: list[str] = []
    for job, log_text in failed_jobs_with_logs:
        if not isinstance(job, dict):
            non_transient_reasons.append("non-object-job")
            continue
        is_tr, reason = classify_job_failure(job, str(log_text or ""))
        jname = str(job.get("name") or "job")
        if is_tr:
            transient_reasons.append(f"{jname}: {reason}")
        else:
            non_transient_reasons.append(f"{jname}: {reason}")

    should_rerun = bool(transient_reasons) and not non_transient_reasons
    return should_rerun, transient_reasons, non_transient_reasons


def fetch_failed_jobs_with_logs(
    owner: str,
    repo: str,
    run_id: int,
    token: str | None,
) -> list[tuple[dict[str, Any], str]]:
    st, data = gh_request(f"/repos/{owner}/{repo}/actions/runs/{run_id}/jobs?per_page=100", token)
    if st != 200 or not isinstance(data, dict):
        return []
    out: list[tuple[dict[str, Any], str]] = []
    for job in data.get("jobs") or []:
        if job.get("conclusion") in ("failure", "timed_out"):
            # Skip alert-on-status job when classifying the build itself.
            if str(job.get("name") or "").lower().startswith("manage ci failure alert"):
                continue
            steps = job.get("steps") or []
            log_text = ""
            if len(steps) > 0:
                lst, ltxt = gh_request(
                    f"/repos/{owner}/{repo}/actions/jobs/{job['id']}/logs",
                    token,
                    expect_text=True,
                )
                if lst == 200 and isinstance(ltxt, str):
                    # Keep last 200 KB to preserve all error details while keeping regex fast.
                    log_text = ltxt[-200000:]
            out.append((job, log_text))
    return out


def list_open_ci_failure_issues(owner: str, repo: str, token: str | None) -> list[dict[str, Any]]:
    st, data = gh_request(
        f"/repos/{owner}/{repo}/issues?state=open&labels=ci-failure&per_page=20",
        token,
    )
    if st == 200 and isinstance(data, list):
        return [i for i in data if isinstance(i, dict) and "pull_request" not in i]
    return []


def close_stale_ci_issues(
    owner: str,
    repo: str,
    run_url: str,
    token: str | None,
    dry_run: bool = False,
) -> tuple[int, str]:
    issues = list_open_ci_failure_issues(owner, repo, token)
    if not issues:
        return 0, "none"
    closed = 0
    for iss in issues:
        num = iss["number"]
        if dry_run:
            print(f"  [DRY-RUN] would close stale ci-failure issue {owner}/{repo}#{num}")
            closed += 1
            continue
        c_st, _ = gh_request(
            f"/repos/{owner}/{repo}/issues/{num}/comments",
            token,
            method="POST",
            payload={"body": f"Daily pipeline recovered and passed on {run_url}. Closing automatically via self-heal reconciler."},
        )
        p_st, _ = gh_request(
            f"/repos/{owner}/{repo}/issues/{num}",
            token,
            method="PATCH",
            payload={"state": "closed"},
        )
        if p_st in (200, 201):
            closed += 1
        elif p_st in (401, 403) or c_st in (401, 403):
            return closed, "forbidden"
    return closed, "closed"


def ensure_ci_failure_issue(
    owner: str,
    repo: str,
    run_url: str,
    event_name: str,
    reasons: list[str],
    token: str | None,
    dry_run: bool = False,
) -> str:
    reason_summary = ", ".join(reasons[:4]) if reasons else "persistent CI failure"
    title = f"Daily build failed: {reason_summary}"[:240]
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = (
        f"Automated daily pipeline failed on `main` ({now_iso}).\n\n"
        f"- **Classification:** {reason_summary}\n"
        f"- **Event:** `{event_name}`\n"
        f"- **Workflow run:** {run_url}\n"
    )
    if dry_run:
        print(f"  [DRY-RUN] would open/update ci-failure issue on {owner}/{repo}: {title}")
        return "dry-run"

    # Ensure ci-failure label exists.
    gh_request(
        f"/repos/{owner}/{repo}/labels",
        token,
        method="POST",
        payload={"name": "ci-failure", "color": "B60205", "description": "Automated daily CI failure alert"},
    )
    open_issues = list_open_ci_failure_issues(owner, repo, token)
    if open_issues:
        num = open_issues[0]["number"]
        st, _ = gh_request(
            f"/repos/{owner}/{repo}/issues/{num}",
            token,
            method="PATCH",
            payload={"title": title, "body": body},
        )
        gh_request(
            f"/repos/{owner}/{repo}/issues/{num}/comments",
            token,
            method="POST",
            payload={"body": f"Latest persistent failing run: {run_url} ({reason_summary})."},
        )
        return "updated" if st in (200, 201) else f"error-{st}"
    st, _ = gh_request(
        f"/repos/{owner}/{repo}/issues",
        token,
        method="POST",
        payload={"title": title, "body": body, "labels": ["ci-failure"]},
    )
    return "opened" if st in (200, 201) else f"error-{st}"


def trigger_rerun_failed_jobs(
    owner: str,
    repo: str,
    run_id: int,
    token: str | None,
    dry_run: bool = False,
) -> str:
    if dry_run:
        print(f"  [DRY-RUN] would rerun failed jobs on {owner}/{repo} run {run_id}")
        return "dry-run"
    st, _ = gh_request(
        f"/repos/{owner}/{repo}/actions/runs/{run_id}/rerun-failed-jobs",
        token,
        method="POST",
    )
    if st in (200, 201, 202, 204):
        return "rerun-triggered"
    if st in (401, 403):
        return "forbidden-needs-cross-repo-token"
    return f"rerun-error-{st}"


def handle_single_run(
    owner: str,
    repo: str,
    run_id: int,
    token: str | None,
    cooldown: int = 30,
    dry_run: bool = False,
) -> int:
    st, run = gh_request(f"/repos/{owner}/{repo}/actions/runs/{run_id}", token)
    if st != 200 or not isinstance(run, dict):
        print(f"ERROR: unable to fetch run {run_id} for {owner}/{repo} (HTTP {st})", file=sys.stderr)
        return 1

    conclusion = str(run.get("conclusion") or "")
    attempt = int(run.get("run_attempt") or 1)
    run_url = str(run.get("html_url") or f"https://github.com/{owner}/{repo}/actions/runs/{run_id}")
    event_name = str(run.get("event") or "schedule")
    branch = str(run.get("head_branch") or "")

    print(f"Inspecting {owner}/{repo} run {run_id}: branch={branch} event={event_name} conclusion={conclusion} attempt={attempt}")

    if branch != "main" or event_name == "pull_request":
        print("Skipping non-main or pull_request run.")
        return 0

    if conclusion == "success":
        closed, status = close_stale_ci_issues(owner, repo, run_url, token, dry_run=dry_run)
        print(f"Run succeeded; stale ci-failure issues closed={closed} ({status}).")
        return 0

    if conclusion not in ("failure", "timed_out", "startup_failure"):
        print(f"Run conclusion {conclusion!r} requires no self-heal action.")
        return 0

    failed_jobs = fetch_failed_jobs_with_logs(owner, repo, run_id, token)
    should_rerun, tr_reasons, non_tr_reasons = classify_run_failure(conclusion, failed_jobs)

    if should_rerun and attempt <= MAX_RUN_ATTEMPT_FOR_RERUN:
        print(f"Transient failure classified ({'; '.join(tr_reasons)}); attempt={attempt}/{MAX_RUN_ATTEMPT_FOR_RERUN + 1}.")
        if cooldown > 0 and not dry_run:
            print(f"Waiting {cooldown}s cooldown before rerunning failed jobs.")
            time.sleep(cooldown)
        res = trigger_rerun_failed_jobs(owner, repo, run_id, token, dry_run=dry_run)
        print(f"Rerun result for {owner}/{repo} run {run_id}: {res}")
        if res == "rerun-triggered" or res == "dry-run":
            return 0
        # If rerun could not be triggered, surface issue cleanly.
        ensure_ci_failure_issue(owner, repo, run_url, event_name, tr_reasons + [res], token, dry_run=dry_run)
        return 0

    reasons = non_tr_reasons if non_tr_reasons else tr_reasons
    if should_rerun and attempt > MAX_RUN_ATTEMPT_FOR_RERUN:
        reasons = [f"transient failure persisted after {attempt} attempts"] + tr_reasons
    print(f"Persistent or non-transient failure ({'; '.join(reasons)}); ensuring ci-failure alert issue.")
    issue_res = ensure_ci_failure_issue(owner, repo, run_url, event_name, reasons, token, dry_run=dry_run)
    print(f"Alert issue result: {issue_res}")
    return 0


def list_public_docker_repos(owner: str, token: str | None) -> list[str]:
    repos: list[str] = []
    page = 1
    while True:
        st, data = gh_request(
            f"/users/{owner}/repos?type=public&per_page=100&page={page}&sort=full_name",
            token,
        )
        if st != 200 or not isinstance(data, list):
            raise RuntimeError(f"Failed to list repositories for {owner} page {page} (HTTP {st})")
        if not data:
            break
        for r in data:
            name = str(r.get("name") or "")
            if name.endswith("-docker") and not r.get("archived") and not r.get("private"):
                repos.append(name)
        if len(data) < 100:
            break
        page += 1
    repos.sort()
    return repos


def get_latest_completed_run(
    owner: str,
    repo: str,
    workflow_file: str,
    token: str | None,
) -> tuple[dict[str, Any] | None, bool]:
    st, data = gh_request(
        f"/repos/{owner}/{repo}/actions/workflows/{workflow_file}/runs?branch=main&per_page=15",
        token,
    )
    if st != 200 or not isinstance(data, dict):
        return None, False
    runs = data.get("workflow_runs") or []
    active = any(r.get("status") in ("queued", "in_progress") and r.get("event") != "pull_request" for r in runs)
    for r in runs:
        if r.get("event") == "pull_request":
            continue
        if r.get("status") == "completed" and r.get("conclusion") in FINAL_CONCLUSIONS:
            return r, active
    return None, active


def reconcile_one_repo(
    owner: str,
    repo: str,
    workflow_file: str,
    token: str | None,
    dry_run: bool = False,
) -> dict[str, Any]:
    latest, active = get_latest_completed_run(owner, repo, workflow_file, token)
    open_issues = list_open_ci_failure_issues(owner, repo, token) if workflow_file == "daily.yml" else []

    rec: dict[str, Any] = {
        "repo": repo,
        "workflow": workflow_file,
        "active": active,
        "conclusion": str(latest.get("conclusion") or "none") if latest else "none",
        "run_id": latest.get("id") if latest else None,
        "run_attempt": int(latest.get("run_attempt") or 1) if latest else 0,
        "run_url": str(latest.get("html_url") or "") if latest else "",
        "open_issues": len(open_issues),
        "action": "none",
        "detail": "",
    }

    if not latest:
        rec["detail"] = "no completed run found"
        return rec

    if rec["conclusion"] == "success":
        if open_issues:
            closed, status = close_stale_ci_issues(owner, repo, rec["run_url"], token, dry_run=dry_run)
            rec["action"] = f"closed-{closed}-stale-issues" if status != "forbidden" else "stale-issue-needs-token"
            rec["detail"] = status
        return rec

    if active:
        rec["action"] = "rebuild-in-progress"
        rec["detail"] = "newer run already active"
        return rec

    failed_jobs = fetch_failed_jobs_with_logs(owner, repo, int(rec["run_id"]), token)
    should_rerun, tr_reasons, non_tr_reasons = classify_run_failure(rec["conclusion"], failed_jobs)

    if should_rerun and rec["run_attempt"] <= MAX_RUN_ATTEMPT_FOR_RERUN:
        res = trigger_rerun_failed_jobs(owner, repo, int(rec["run_id"]), token, dry_run=dry_run)
        rec["action"] = res
        rec["detail"] = "; ".join(tr_reasons)
    elif should_rerun:
        rec["action"] = "max-reruns-reached"
        rec["detail"] = "; ".join(tr_reasons)
    else:
        rec["action"] = "non-transient-failure"
        rec["detail"] = "; ".join(non_tr_reasons)
    return rec


def handle_reconcile_all(owner: str, token: str | None, dry_run: bool = False) -> int:
    repos = list_public_docker_repos(owner, token)
    print(f"Reconciling {len(repos)} public *-docker repositories plus {owner}.github.io (dry_run={dry_run}).")

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(reconcile_one_repo, owner, r, "daily.yml", token, dry_run) for r in repos]
        for wf in ("pages.yml", "mirror-sync.yml"):
            futs.append(pool.submit(reconcile_one_repo, owner, f"{owner}.github.io", wf, token, dry_run))
        for fut in futs:
            results.append(fut.result())

    docker_res = sorted([r for r in results if r["workflow"] == "daily.yml"], key=lambda x: x["repo"])
    catalog_res = [r for r in results if r["workflow"] != "daily.yml"]

    passing = sum(1 for r in docker_res if r["conclusion"] == "success")
    failing = [r for r in docker_res if r["conclusion"] != "success"]
    reruns = [r for r in results if r["action"] in ("rerun-triggered", "dry-run")]
    closed_issues = [r for r in docker_res if r["action"].startswith("closed-")]
    open_issues_total = sum(r["open_issues"] for r in docker_res)

    summary_lines = [
        "## Self-Healing CI Reconciler Summary",
        "",
        f"- **Docker image repositories passing:** `{passing}/{len(docker_res)}`",
        f"- **Open `ci-failure` issues detected:** `{open_issues_total}`",
        f"- **Transient reruns triggered:** `{len(reruns)}`",
        f"- **Stale issues auto-closed:** `{len(closed_issues)}`",
        "",
    ]
    if catalog_res:
        summary_lines.append("### Catalog Workflows")
        for r in catalog_res:
            summary_lines.append(
                f"- `{r['repo']}` / `{r['workflow']}`: `{r['conclusion']}` (attempt {r['run_attempt']}, action: `{r['action']}`)"
            )
        summary_lines.append("")

    if failing:
        summary_lines.append("### Non-Passing Repositories")
        for r in failing:
            summary_lines.append(
                f"- `{r['repo']}`: `{r['conclusion']}` (attempt {r['run_attempt']}, action: `{r['action']}`) - {r['detail']} ({r['run_url']})"
            )
        summary_lines.append("")
    else:
        summary_lines.append("All container image repositories are currently green.")

    summary_md = "\n".join(summary_lines) + "\n"
    print(summary_md)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_md)
    return 0


def handle_repo_latest(
    owner: str,
    repo: str,
    token: str | None,
    cooldown: int = 0,
    dry_run: bool = False,
) -> int:
    latest, active = get_latest_completed_run(owner, repo, "daily.yml", token)
    if not latest:
        print(f"No completed daily.yml run found on main for {owner}/{repo}.")
        return 0
    if active and latest.get("conclusion") != "success":
        print(f"A newer daily.yml run is already active for {owner}/{repo}; skipping self-heal action.")
        return 0
    return handle_single_run(
        owner,
        repo,
        int(latest["id"]),
        token,
        cooldown=cooldown,
        dry_run=dry_run,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Self-healing GitHub Actions CI reconciler.")
    parser.add_argument("--mode", choices=("single-run", "repo-latest", "reconcile-all"), required=True)
    parser.add_argument("--owner", default="dgcosenza")
    parser.add_argument("--repo", default="")
    parser.add_argument("--run-id", type=int, default=0)
    parser.add_argument("--cooldown", type=int, default=30)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if args.mode == "single-run":
        if not args.repo or not args.run_id:
            print("ERROR: --repo and --run-id are required for single-run mode.", file=sys.stderr)
            return 2
        return handle_single_run(
            args.owner,
            args.repo,
            args.run_id,
            token or None,
            cooldown=args.cooldown,
            dry_run=args.dry_run,
        )
    if args.mode == "repo-latest":
        if not args.repo:
            print("ERROR: --repo is required for repo-latest mode.", file=sys.stderr)
            return 2
        return handle_repo_latest(
            args.owner,
            args.repo,
            token or None,
            cooldown=args.cooldown,
            dry_run=args.dry_run,
        )
    return handle_reconcile_all(args.owner, token or None, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
