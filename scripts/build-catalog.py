#!/usr/bin/env python3
"""Build the public FNX Labs container image catalog site (HTML + JSON)."""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime as dt
import hashlib
import html
import json
import os
import pathlib
import re
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from typing import Any

USER_AGENT = "dgcosenza-container-catalog/1.0"
API_BASE = "https://api.github.com"
SCORECARD_BASE = "https://api.scorecard.dev/projects/github.com"
BEST_PRACTICES_BASE = "https://www.bestpractices.dev"
GITLAB_REGISTRY_API = "https://gitlab.com/api/v4/projects/{owner}%2Fcontainers/registry/repositories?per_page=100"
GITLAB_PROJECT_API = "https://gitlab.com/api/v4/projects/{owner}%2Fcontainers"
DOCKERHUB_REPOS_API = "https://hub.docker.com/v2/repositories/{owner}/?page_size=100"
PREVIOUS_CATALOG_URL = "https://catalog.fnxlabs.net.ar/catalog.json"
RETENTION_POLICY_PATH = pathlib.Path(__file__).resolve().parents[1] / "retention-policy.json"
DEFAULT_RETENTION_POLICY: dict[str, Any] = {
    "policy_version": "1.0",
    "effective_date": "2026-12-19",
    "maintainer": "Daniel G. Cosenza from FNX Labs",
    "policy_url": "https://catalog.fnxlabs.net.ar/#retention-policy",
    "documentation_url": "https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md",
    "machine_readable_url": "https://catalog.fnxlabs.net.ar/retention-policy.json",
    "schedule": {
        "frequency": "weekly",
        "cadence": "Sundays 03:00-06:15 UTC",
        "registries": ["Docker Hub", "GHCR", "GitLab Container Registry"],
    },
    "rules": {
        "floating_and_series_tags": {
            "retention": "indefinite",
            "examples": ["latest", "11.8", "12.3", "8.4", "8", "2022-latest", "nightly"],
        },
        "upstream_version_tags": {
            "retention": "current + 2 previous versions per track",
            "min_age_days": 30,
            "min_keep_versions": 3,
        },
        "daily_dated_snapshots": {
            "pattern": "*-YYYYMMDD",
            "max_age_days": 30,
            "min_keep_per_track": 14,
        },
        "commit_sha_tags": {
            "pattern": "sha-<short>, *-sha-<short>",
            "max_age_days": 14,
            "min_keep_per_track": 7,
        },
        "untagged_and_orphaned_referrers": {
            "max_age_days": 14,
            "protects_live_children_and_signatures": True,
        },
        "github_releases_and_sboms": {
            "retention": "indefinite",
        },
    },
}


def load_retention_policy() -> dict[str, Any]:
    if RETENTION_POLICY_PATH.is_file():
        try:
            data = json.loads(RETENTION_POLICY_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_RETENTION_POLICY))
# Completed-run conclusions that are a real verdict on the build. Cancelled or
# skipped runs (e.g. superseded by a newer push) say nothing about image health.
FINAL_CONCLUSIONS = {"success", "failure", "timed_out", "startup_failure", "action_required"}
VALID_RUNTIME_MODES = ("rootless", "drops-privileges", "root")
PRIV_DROP_RE = re.compile(
    r"\b(setpriv|gosu|su-exec|runuser|s6-setuidgid)\b"
    r"|chroot\s+--userspec\b"
    r"|spawn-fcgi\b[^\n]*-u\s+(?!root\b|0\b)\S+",
    re.IGNORECASE,
)
CONF_USER_RE = re.compile(
    r"^\s*(?:user\s+(?!root\b|0\b)([a-z_][a-z0-9_-]*)\s*;|username:\s*\"?(?!root\b|0\b)([a-z_][a-z0-9_-]*)\"?)",
    re.IGNORECASE | re.MULTILINE,
)


def short_runtime_user(user: str) -> str:
    """Compact OCI User string for crisp badge/pill rendering."""
    u = (user or "").strip()
    if not u:
        return ""
    if ":" in u:
        left, right = u.split(":", 1)
        if not (left.isdigit() and right.isdigit()):
            if left == right or len(u) > 14:
                return left
    return u


def _as_mapping(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_dict_copy(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, dict) else {}


def _as_str_list(val: Any) -> list[str]:
    if not isinstance(val, list):
        return []
    return [str(item) for item in val]


def _as_int(val: Any, default: int = 0) -> int:
    if val is None or val is False:
        return default
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if val != val or val in (float("inf"), float("-inf")):
            return default
        return int(val)
    if isinstance(val, str):
        text = val.strip()
        if not text:
            return default
        try:
            return int(text, 10)
        except ValueError:
            return default
    return default


class _StripAuthOnSameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req:
            old_p = urllib.parse.urlsplit(req.full_url)
            new_p = urllib.parse.urlsplit(newurl)
            same_origin = (
                old_p.scheme.lower() == new_p.scheme.lower()
                and (old_p.hostname or "").lower() == (new_p.hostname or "").lower()
                and old_p.port == new_p.port
            )
            if not same_origin:
                new_req.headers.pop("Authorization", None)
                new_req.unredirected_hdrs.pop("Authorization", None)
        return new_req


_HTTP_OPENER = urllib.request.build_opener(_StripAuthOnSameOriginRedirect())


def _safe_https_url(url: str | None, fallback: str) -> str:
    val = (url or "").strip()
    if val and not any(ord(ch) < 32 or ch.isspace() for ch in val):
        try:
            parsed = urllib.parse.urlsplit(val)
        except ValueError:
            return fallback
        if parsed.scheme == "https" and parsed.netloc:
            return val
    return fallback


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
    default_delay = float(min(30, 2 ** attempt))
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


def _fetch_ghcr_oci_config(repo: str, digest_or_tag: str, attempts: int = 3) -> dict[str, Any] | None:
    """Fetch the linux/amd64 (or first linux) OCI image config JSON anonymously from GHCR."""
    tok_url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{urllib.parse.quote(repo, safe='/')}:pull"
    accept = ", ".join([
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ])
    for attempt in range(1, max(1, attempts) + 1):
        try:
            tok_data = http_get_json(tok_url, timeout=15, attempts=1)
            reg_tok = (tok_data or {}).get("token") if isinstance(tok_data, dict) else None
            if not reg_tok:
                raise OSError("missing ghcr token")
            m_req = urllib.request.Request(
                f"https://ghcr.io/v2/{repo}/manifests/{digest_or_tag}",
                headers={"Authorization": f"Bearer {reg_tok}", "Accept": accept, "User-Agent": USER_AGENT},
            )
            with _HTTP_OPENER.open(m_req, timeout=15) as resp:
                manifest = json.loads(resp.read().decode("utf-8"))
            if not isinstance(manifest, dict):
                return None
            if isinstance(manifest.get("manifests"), list):
                chosen = None
                for sub in manifest["manifests"]:
                    if not isinstance(sub, dict):
                        continue
                    plat = sub.get("platform") if isinstance(sub.get("platform"), dict) else {}
                    if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
                        chosen = sub.get("digest")
                        break
                if not chosen:
                    for sub in manifest["manifests"]:
                        if not isinstance(sub, dict):
                            continue
                        plat = sub.get("platform") if isinstance(sub.get("platform"), dict) else {}
                        if plat.get("os") == "linux":
                            chosen = sub.get("digest")
                            break
                if not chosen:
                    return None
                sub_req = urllib.request.Request(
                    f"https://ghcr.io/v2/{repo}/manifests/{chosen}",
                    headers={"Authorization": f"Bearer {reg_tok}", "Accept": accept, "User-Agent": USER_AGENT},
                )
                with _HTTP_OPENER.open(sub_req, timeout=15) as resp:
                    manifest = json.loads(resp.read().decode("utf-8"))
                if not isinstance(manifest, dict):
                    return None
            cfg_dig = _as_mapping(manifest.get("config")).get("digest")
            if not cfg_dig:
                return None
            cfg_req = urllib.request.Request(
                f"https://ghcr.io/v2/{repo}/blobs/{cfg_dig}",
                headers={"Authorization": f"Bearer {reg_tok}", "User-Agent": USER_AGENT},
            )
            with _HTTP_OPENER.open(cfg_req, timeout=15) as resp:
                cfg_doc = json.loads(resp.read().decode("utf-8"))
                return cfg_doc if isinstance(cfg_doc, dict) else None
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, AttributeError, TypeError, ValueError):
            if attempt < attempts:
                time.sleep(attempt)
    return None


def classify_runtime_posture(
    owner: str,
    repo_name: str,
    hub_slug: str,
    ghcr_digest: str,
    token: str | None,
    prev: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Determine runtime privilege posture from the live OCI config and repo entrypoints."""
    prev = prev or {}
    tag_or_dig = ghcr_digest.split("@", 1)[1] if "@" in ghcr_digest else "latest"
    oci_cfg = _fetch_ghcr_oci_config(f"{owner}/{hub_slug}", tag_or_dig)
    if not isinstance(oci_cfg, dict):
        prev_mode = str(prev.get("runtime_mode") or "")
        prev_user = str(prev.get("runtime_user") or "")
        if prev_mode in VALID_RUNTIME_MODES:
            return prev_mode, prev_user
        return "root", "root"

    cfg = _as_mapping(oci_cfg.get("config"))
    oci_user = str(cfg.get("User") or "").strip()
    if oci_user and oci_user.lower() not in ("0", "root", "0:0", "root:root"):
        return "rootless", oci_user

    env_raw = cfg.get("Env")
    cmd_raw = cfg.get("Cmd")
    env_list = [str(e) for e in env_raw] if isinstance(env_raw, list) else []
    cmd_list = [str(c) for c in cmd_raw] if isinstance(cmd_raw, list) else []
    for env in env_list:
        if env.startswith("DNSMASQ_USER="):
            val = env.split("=", 1)[1].strip()
            if val and val.lower() not in ("0", "root"):
                return "drops-privileges", val
        if env.startswith("APACHE_RUN_USER="):
            val = env.split("=", 1)[1].strip()
            if val and val.lower() not in ("0", "root"):
                return "drops-privileges", val
    if any("apache2-foreground" in c for c in cmd_list):
        return "drops-privileges", "www-data"

    # Inspect entrypoint scripts & daemon configs in the repository for explicit privilege drop
    full_name = f"{owner}/{repo_name}"
    tree_resp = http_get_json(f"{API_BASE}/repos/{full_name}/git/trees/main?recursive=1", token=token, attempts=2)
    candidates: list[str] = []
    if isinstance(tree_resp, dict):
        for entry in tree_resp.get("tree") or []:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            p = str(entry.get("path") or "")
            if p.startswith((".github/", "tests/")):
                continue
            bn = p.split("/")[-1].lower()
            if (
                "entrypoint" in bn
                or bn == "init.sh"
                or bn.endswith(".conf") and (p.startswith(("defaults/", "config/")))
            ):
                candidates.append(p)
    for rel_path in candidates[:6]:
        fresp = http_get_json(
            f"{API_BASE}/repos/{full_name}/contents/{urllib.parse.quote(rel_path)}",
            token=token,
            attempts=2,
        )
        if not (isinstance(fresp, dict) and fresp.get("content")):
            continue
        try:
            txt = base64.b64decode(fresp["content"]).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if rel_path.endswith(".conf"):
            m = CONF_USER_RE.search(txt)
            if m:
                dropped = m.group(1) or m.group(2) or "non-root"
                return "drops-privileges", dropped
        elif PRIV_DROP_RE.search(txt):
            return "drops-privileges", "non-root"

    return "root", "root"


def load_forbidden_regex() -> re.Pattern[str] | None:
    script = pathlib.Path(".github/scripts/public-check.sh")
    if script.exists():
        for line in script.read_text(encoding="utf-8").splitlines():
            if line.startswith("FORBIDDEN='") and line.endswith("'"):
                return re.compile(line[len("FORBIDDEN='") : -1], re.IGNORECASE)
    return None


FORBIDDEN_RE = load_forbidden_regex()


TYPO_DASH_RE = re.compile(r"\s*[\u2014\u2015]\s*")
TYPO_ELLIPSIS_RE = re.compile(r"\s*(?:\u2026|(?<![./])\.{3}(?![./]))")


def normalize_typography(val: str) -> str:
    """House style: hyphens instead of em dashes, and no ellipses in visible text."""
    val = TYPO_DASH_RE.sub(" - ", val)
    return TYPO_ELLIPSIS_RE.sub("", val)


def sanitize_text(val: str | None) -> str:
    if not val:
        return ""
    if FORBIDDEN_RE and FORBIDDEN_RE.search(val):
        return ""
    return normalize_typography(val).strip()


def http_get_json(
    url: str, token: str | None = None, timeout: int = 20, attempts: int = 1
) -> Any | None:
    """GET a JSON document. Retries transient failures (timeouts, 429, 5xx) with backoff.

    A 404 is treated as a definitive "no data" answer and is not retried.
    """
    is_github = url.startswith(API_BASE)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json" if is_github else "application/json",
    }
    if token and is_github:
        headers["Authorization"] = f"Bearer {token}"
        headers["X-GitHub-Api-Version"] = "2022-11-28"
    for attempt in range(1, max(1, attempts) + 1):
        req = urllib.request.Request(url, headers=headers)
        delay: float | None = None
        try:
            with _HTTP_OPENER.open(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if not _is_retryable_http_error(exc):
                return None
            delay = _retry_delay_seconds(exc, attempt)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            delay = float(min(30, 2 ** attempt))
        if attempt < attempts and delay is not None:
            time.sleep(delay)
    return None


def load_previous_catalog() -> dict[str, dict[str, Any]]:
    """Last published catalog, keyed by repo name, used only as a fallback for
    third-party scores when their public API is temporarily unreachable."""
    data = http_get_json(PREVIOUS_CATALOG_URL, attempts=3)
    if not isinstance(data, dict):
        return {}
    if isinstance(data.get("summary"), dict):
        PREVIOUS_SUMMARY.clear()
        PREVIOUS_SUMMARY.update(data["summary"])
    return {
        str(i.get("repo_name")): i
        for i in data.get("images") or []
        if isinstance(i, dict) and i.get("repo_name")
    }


PREVIOUS: dict[str, dict[str, Any]] = {}
PREVIOUS_SUMMARY: dict[str, Any] = {}
GITLAB_REPO_URLS: dict[str, str] = {}
DOCKERHUB_STATS: dict[str, dict[str, int]] = {}
GITHUB_ACCOUNT_STARS: int | None = None


def format_compact_count(value: int) -> str:
    """Format large counters cleanly for Shields.io badges (e.g. 478.0k, 1.2M)."""
    n = max(0, int(value))
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}k"
    return str(n)


def load_dockerhub_stats(owner: str) -> tuple[dict[str, dict[str, int]], int | None, int | None]:
    """Fetch per-repo and account-wide Docker Hub stars and pulls via public API."""
    stats: dict[str, dict[str, int]] = {}
    url: str | None = DOCKERHUB_REPOS_API.format(owner=urllib.parse.quote(owner, safe=""))
    total_stars = 0
    total_pulls = 0
    pages = 0
    while url and pages < 20:
        parsed_u = urllib.parse.urlsplit(url)
        if parsed_u.scheme.lower() != "https" or (parsed_u.hostname or "").lower() != "hub.docker.com":
            break
        data = http_get_json(url, attempts=3)
        if not isinstance(data, dict):
            return (stats, None, None) if not stats else (stats, total_stars, total_pulls)
        for entry in data.get("results") or []:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            slug = str(entry["name"])
            stars = _as_int(entry.get("star_count"))
            pulls = _as_int(entry.get("pull_count"))
            stats[slug] = {"stars": stars, "pulls": pulls}
            total_stars += stars
            total_pulls += pulls
        nxt = data.get("next")
        url = nxt if isinstance(nxt, str) and nxt else None
        pages += 1
    return stats, total_stars, total_pulls


def parse_ghcr_downloads_html(page_html: str) -> int | None:
    """Extract the exact integer 'Total downloads' from a public GitHub Packages HTML page."""
    idx = page_html.find("Total downloads")
    if idx < 0:
        return None
    window = page_html[idx : idx + 240]
    m = re.search(r'<h3[^>]{0,120}\btitle="([0-9,]+)"', window)
    if m:
        digits = m.group(1).replace(",", "")
        if digits.isdigit():
            return int(digits)
    return None


def fetch_ghcr_package_downloads(
    owner: str,
    repo_name: str,
    pkg_slug: str,
    timeout: int = 12,
    attempts: int = 2,
) -> int | None:
    """Fetch public GHCR package Total downloads from the GitHub Packages HTML page."""
    url = (
        f"https://github.com/{urllib.parse.quote(owner, safe='')}/"
        f"{urllib.parse.quote(repo_name, safe='')}/pkgs/container/"
        f"{urllib.parse.quote(pkg_slug, safe='')}"
    )
    for attempt in range(1, max(1, attempts) + 1):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
        )
        try:
            with _HTTP_OPENER.open(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            return parse_ghcr_downloads_html(body)
        except urllib.error.HTTPError as exc:
            if _is_retryable_http_error(exc) and attempt < attempts:
                time.sleep(min(5.0, _retry_delay_seconds(exc, attempt)))
                continue
            return None
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < attempts:
                time.sleep(min(3.0, float(attempt)))
                continue
            return None
    return None


def load_gitlab_project_stars(owner: str) -> int | None:
    """Fetch star_count for the owner's public GitLab containers project."""
    url = GITLAB_PROJECT_API.format(owner=urllib.parse.quote(owner, safe=""))
    data = http_get_json(url, attempts=3)
    if isinstance(data, dict) and isinstance(data.get("star_count"), int):
        return int(data["star_count"])
    return None


def load_gitlab_repo_urls(owner: str) -> dict[str, str]:
    """Resolve direct per-image GitLab Container Registry URLs via public GitLab API."""
    url = GITLAB_REGISTRY_API.format(owner=urllib.parse.quote(owner, safe=""))
    data = http_get_json(url, attempts=3)
    urls: dict[str, str] = {}
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict) and entry.get("name") and entry.get("id"):
                urls[str(entry["name"])] = (
                    f"https://gitlab.com/{owner}/containers/container_registry/{entry['id']}"
                )
    return urls


def list_docker_repos(owner: str, token: str | None) -> list[dict[str, Any]]:
    global GITHUB_ACCOUNT_STARS
    repos: list[dict[str, Any]] = []
    account_stars = 0
    page = 1
    while True:
        data = http_get_json(
            f"{API_BASE}/users/{owner}/repos?type=public&per_page=100&page={page}&sort=full_name",
            token=token,
            attempts=4,
        )
        if data is None:
            raise RuntimeError(f"GitHub API failed while listing public repos for {owner} (page {page})")
        if not isinstance(data, list):
            raise RuntimeError(f"Unexpected GitHub API payload while listing repos (page {page})")
        if not data:
            break
        for r in data:
            if not r.get("private"):
                account_stars += int(r.get("stargazers_count") or 0)
            name = r.get("name") or ""
            if name.endswith("-docker") and not r.get("archived") and not r.get("private"):
                repos.append(r)
        if len(data) < 100:
            break
        page += 1
    GITHUB_ACCOUNT_STARS = account_stars
    repos.sort(key=lambda r: r["name"])
    return repos


def validate_catalog_completeness(
    images: list[dict[str, Any]],
    previous: dict[str, dict[str, Any]] | None = None,
    min_repos: int = 0,
    max_drop: int = 2,
    allow_shrink: bool = False,
) -> list[str]:
    """Fail-closed guard preventing degraded or partial repo counts from overwriting catalog.json."""
    errors: list[str] = []
    count = len(images)
    if count == 0:
        errors.append("refusing to write empty catalog (0 repositories)")
        return errors
    if min_repos > 0 and count < min_repos:
        errors.append(f"catalog count {count} is below required minimum {min_repos}")
    prev_count = len(previous) if previous else 0
    if not allow_shrink and prev_count >= 10 and count < prev_count - max_drop:
        errors.append(
            f"catalog count dropped from {prev_count} to {count} (exceeds max allowed drop of {max_drop})"
        )
    return errors


def _atomic_write_text(path: pathlib.Path, content: str) -> None:
    tmp_path = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def parse_versions(vdata: Any, slug: str, owner: str) -> dict[str, Any]:
    if not isinstance(vdata, dict):
        return {}

    # Multi-series / multi-track format (e.g., mariadb-docker with tracks: {"11.8": ..., "12.3": ...})
    series_map = vdata.get("series") if isinstance(vdata.get("series"), dict) and vdata["series"] else vdata.get("tracks")
    if isinstance(series_map, dict) and series_map:
        keys = sorted(series_map.keys(), key=lambda item: str(item))
        vers = [str(series_map[k].get("version") or k) for k in keys if isinstance(series_map[k], dict)]
        fixable = 0
        unfixed_union: set[str] = set()
        digest = ""
        ghcr_digest = ""
        sizes_mb: dict[str, Any] = {}
        for k in keys:
            s = series_map[k]
            if not isinstance(s, dict):
                continue
            fixable = max(
                fixable,
                _as_int(s.get("trivy_fixable_critical_high", s.get("fixable_critical_high", 0))),
                _as_int(s.get("grype_fixable_critical_high", 0)),
            )
            unfixed = s.get("unfixed_cves")
            if isinstance(unfixed, list):
                for c in unfixed:
                    unfixed_union.add(str(c))
            if s.get("digest"):
                digest = str(s["digest"])
            if s.get("ghcr_digest"):
                ghcr_digest = str(s["ghcr_digest"])
            if isinstance(s.get("sizes_mb"), dict) and s["sizes_mb"]:
                sizes_mb = dict(s["sizes_mb"])
        return {
            "image": str(vdata.get("image") or f"{owner}/{slug}"),
            "upstream_name": str(vdata.get("upstream_name") or ""),
            "upstream_version": " / ".join(vers),
            "upstream_license": str(vdata.get("upstream_license") or ""),
            "packaging_license": str(vdata.get("packaging_license") or "MIT"),
            "debian_version": str(vdata.get("debian_version") or ""),
            "base_os": str(_as_mapping(vdata.get("components")).get("Base OS") or ""),
            "base_image": str(vdata.get("base_image") or ""),
            "architectures": _as_str_list(vdata.get("architectures")),
            "sizes_mb": sizes_mb,
            "signed": bool(vdata.get("signed", False)),
            "slsa_provenance": bool(vdata.get("slsa_provenance", False)),
            "build_date": str(vdata.get("build_date") or vdata.get("last_updated") or ""),
            "image_digest": digest,
            "ghcr_digest": ghcr_digest,
            "fixable_critical_high": fixable,
            "unfixed_cve_count": len(unfixed_union),
            "target_digests": _as_dict_copy(vdata.get("target_digests")),
        }

    unfixed = vdata.get("unfixed_cves") or []
    if not isinstance(unfixed, list):
        unfixed = []
    fixable_raw = vdata.get("fixable_critical_high")
    if fixable_raw is None:
        fixable_raw = max(
            _as_int(vdata.get("trivy_fixable_critical_high", 0)),
            _as_int(vdata.get("grype_fixable_critical_high", 0)),
        )
    digest = str(vdata.get("image_digest") or vdata.get("last_digest") or "")
    ghcr_digest = str(vdata.get("ghcr_digest") or "")
    return {
        "image": str(vdata.get("image") or f"{owner}/{slug}"),
        "upstream_name": str(vdata.get("upstream_name") or ""),
        "upstream_version": str(vdata.get("upstream_version") or vdata.get("version") or ""),
        "upstream_license": str(vdata.get("upstream_license") or ""),
        "packaging_license": str(vdata.get("packaging_license") or "MIT"),
        "debian_version": str(vdata.get("debian_version") or ""),
        "base_os": str(_as_mapping(vdata.get("components")).get("Base OS") or ""),
        "base_image": str(vdata.get("base_image") or ""),
        "architectures": _as_str_list(vdata.get("architectures")),
        "sizes_mb": _as_dict_copy(vdata.get("sizes_mb")),
        "signed": bool(vdata.get("signed", False)),
        "slsa_provenance": bool(vdata.get("slsa_provenance", False)),
        "build_date": str(vdata.get("build_date") or vdata.get("last_updated") or ""),
        "image_digest": digest,
        "ghcr_digest": ghcr_digest,
        "fixable_critical_high": _as_int(fixable_raw),
        "unfixed_cve_count": len(unfixed),
        "target_digests": _as_dict_copy(vdata.get("target_digests")),
    }


def fetch_repo_record(owner: str, repo: dict[str, Any], token: str | None) -> dict[str, Any]:
    name = repo["name"]
    slug = name[: -len("-docker")]
    full_name = f"{owner}/{name}"

    # 1. versions.json
    vdata = None
    vresp = http_get_json(f"{API_BASE}/repos/{full_name}/contents/versions.json", token=token, attempts=3)
    if isinstance(vresp, dict) and vresp.get("content"):
        try:
            vdata = json.loads(base64.b64decode(vresp["content"]).decode("utf-8"))
        except Exception:
            vdata = None
    parsed = parse_versions(vdata, slug, owner)

    # 2. Upstream license fallback from README badge if not in versions.json
    upstream_license = parsed.get("upstream_license") or ""
    if not upstream_license:
        rresp = http_get_json(f"{API_BASE}/repos/{full_name}/readme", token=token, attempts=3)
        if isinstance(rresp, dict) and rresp.get("content"):
            try:
                readme_txt = base64.b64decode(rresp["content"]).decode("utf-8", errors="ignore")
                m = re.search(r"img\.shields\.io/badge/upstream-([A-Za-z0-9_.+-]+?)-(?:green|blue|orange|yellow|brightgreen|informational|lightgrey)", readme_txt)
                if m:
                    upstream_license = m.group(1).replace("--", "-")
            except Exception:
                pass

    # 3. Daily CI: the latest COMPLETED daily.yml run on main with a real verdict.
    # Queued / in-progress runs never become the status; they only set a note.
    ci_status = "unavailable"
    ci_url = f"https://github.com/{full_name}/actions/workflows/daily.yml"
    ci_updated = ""
    ci_run_id = None
    wf_runs = f"{API_BASE}/repos/{full_name}/actions/workflows/daily.yml/runs?branch=main"
    done = http_get_json(f"{wf_runs}&status=completed&per_page=30", token=token, attempts=3)
    completed_runs = done.get("workflow_runs") if isinstance(done, dict) else None
    for run in completed_runs or []:
        if not isinstance(run, dict):
            continue
        concl = run.get("conclusion")
        if concl in FINAL_CONCLUSIONS:
            ci_status = "success" if concl == "success" else "failure"
            ci_url = run.get("html_url") or ci_url
            ci_updated = run.get("updated_at") or ""
            ci_run_id = run.get("id")
            break
    ci_rebuild_running = False
    for state in ("in_progress", "queued"):
        active = http_get_json(f"{wf_runs}&status={state}&per_page=1", token=token, attempts=2)
        if isinstance(active, dict) and active.get("workflow_runs"):
            ci_rebuild_running = True
            break

    # 4. Latest GitHub Release + signed/provenance/SBOM assets
    rel_tag = ""
    rel_url = f"https://github.com/{full_name}/releases"
    rel_signed = False
    rel_provenance = False
    rel_sbom = False
    rel = http_get_json(f"{API_BASE}/repos/{full_name}/releases/latest", token=token, attempts=3)
    if isinstance(rel, dict) and rel.get("tag_name"):
        rel_tag = str(rel["tag_name"])
        rel_url = str(rel.get("html_url") or rel_url)
        assets = rel.get("assets") if isinstance(rel.get("assets"), list) else []
        asset_names = [str(a.get("name") or "") for a in assets if isinstance(a, dict)]
        rel_signed = any(a.endswith((".sigstore.json", ".sig", ".asc", ".bundle")) for a in asset_names)
        rel_provenance = any(a.endswith(".intoto.jsonl") for a in asset_names)
        rel_sbom = any(".spdx." in a or ".cdx." in a for a in asset_names)

    # 5. OpenSSF Scorecard score (published by each repo's scorecard.yml).
    prev = PREVIOUS.get(name) or {}
    sc_score: float | None = None
    sc_date = ""
    sc = http_get_json(f"{SCORECARD_BASE}/{full_name}", attempts=4)
    if isinstance(sc, dict) and isinstance(sc.get("score"), (int, float)):
        sc_score = round(float(sc["score"]), 1)
        sc_date = str(sc.get("date") or "")
    elif isinstance(prev.get("scorecard_score"), (int, float)):
        sc_score = float(prev["scorecard_score"])
        sc_date = str(prev.get("scorecard_date") or "")

    # 6. OpenSSF Best Practices badge (looked up by exact repository URL).
    bp_id: int | None = None
    bp_level = ""
    repo_html = f"https://github.com/{full_name}"
    bp = http_get_json(
        f"{BEST_PRACTICES_BASE}/en/projects.json?url={urllib.parse.quote(repo_html, safe='')}",
        attempts=4,
    )
    if isinstance(bp, list):
        for proj in bp:
            if isinstance(proj, dict) and str(proj.get("repo_url") or "").rstrip("/") == repo_html:
                bp_id = _as_int(proj.get("id"), default=-1)
                if bp_id < 0:
                    bp_id = None
                    continue
                bp_level = str(proj.get("badge_level") or "")
                break
    elif prev.get("bestpractices_id"):
        bp_id = _as_int(prev.get("bestpractices_id"), default=-1)
        if bp_id < 0:
            bp_id = None
        else:
            bp_level = str(prev.get("bestpractices_level") or "")
    image_ref = parsed.get("image") or f"{owner}/{slug}"
    hub_slug = image_ref.split("/", 1)[1] if "/" in image_ref else slug
    hub_images = [hub_slug]
    target_digests = parsed.get("target_digests") or {}
    if isinstance(target_digests, dict) and len(target_digests) > 1:
        prefix = ""
        for tname in target_digests:
            if hub_slug.endswith(f"-{tname}"):
                prefix = hub_slug[: -len(tname)]
                break
        if prefix:
            derived = [f"{prefix}{tname}" for tname in target_digests]
            if hub_slug in derived:
                derived.remove(hub_slug)
                derived.insert(0, hub_slug)
            hub_images = derived
    pkg_lic = _as_mapping(repo.get("license")).get("spdx_id") or parsed.get("packaging_license") or "MIT"
    img_dig = sanitize_text(parsed.get("image_digest"))
    sha_part = img_dig.split("@", 1)[1] if "@" in img_dig else ""
    gitlab_ref = f"registry.gitlab.com/{owner}/containers/{hub_slug}"
    gitlab_digest = f"{gitlab_ref}@{sha_part}" if sha_part else ""
    fallback_gl_url = f"https://gitlab.com/{owner}/containers/container_registry"
    prev_gl_urls = prev.get("gitlab_urls") if isinstance(prev.get("gitlab_urls"), dict) else {}
    gitlab_urls: dict[str, str] = {}
    for h in hub_images:
        gitlab_urls[h] = (
            GITLAB_REPO_URLS.get(h)
            or (prev_gl_urls.get(h) if isinstance(prev_gl_urls.get(h), str) else "")
            or fallback_gl_url
        )
    gitlab_url = gitlab_urls.get(hub_slug) or prev.get("gitlab_url") or fallback_gl_url
    runtime_mode, runtime_user = classify_runtime_posture(
        owner, name, hub_slug, sanitize_text(parsed.get("ghcr_digest")), token, prev
    )
    github_stars = _as_int(repo.get("stargazers_count"))
    if DOCKERHUB_STATS:
        dockerhub_stars = sum(int((DOCKERHUB_STATS.get(h) or {}).get("stars") or 0) for h in hub_images)
        dockerhub_pulls = sum(int((DOCKERHUB_STATS.get(h) or {}).get("pulls") or 0) for h in hub_images)
    else:
        dockerhub_stars = int(prev.get("dockerhub_stars") or 0)
        dockerhub_pulls = int(prev.get("dockerhub_pulls") or 0)

    prev_ghcr_map = prev.get("ghcr_pulls_by_image") if isinstance(prev.get("ghcr_pulls_by_image"), dict) else {}
    ghcr_pulls_by_image: dict[str, int] = {}
    ghcr_any_live = False
    ghcr_all_live = True
    for h in hub_images:
        dl = fetch_ghcr_package_downloads(owner, name, h)
        if dl is not None:
            ghcr_pulls_by_image[h] = dl
            ghcr_any_live = True
        else:
            ghcr_all_live = False
            if isinstance(prev_ghcr_map.get(h), int):
                ghcr_pulls_by_image[h] = int(prev_ghcr_map[h])
    if ghcr_all_live and ghcr_pulls_by_image:
        ghcr_pulls = sum(ghcr_pulls_by_image.values())
    elif ghcr_any_live and len(ghcr_pulls_by_image) == len(hub_images):
        ghcr_pulls = sum(ghcr_pulls_by_image.values())
    else:
        ghcr_pulls = max(
            sum(ghcr_pulls_by_image.values()),
            int(prev.get("ghcr_pulls") or 0),
        )
    total_pulls = dockerhub_pulls + ghcr_pulls

    return {
        "name": slug,
        "repo_name": name,
        "repo_url": repo["html_url"],
        "description": sanitize_text(repo.get("description")),
        "github_stars": github_stars,
        "dockerhub_stars": dockerhub_stars,
        "dockerhub_pulls": dockerhub_pulls,
        "ghcr_pulls": ghcr_pulls,
        "ghcr_pulls_by_image": ghcr_pulls_by_image,
        "total_pulls": total_pulls,
        "image": image_ref,
        "hub_images": hub_images,
        "hub_url": f"https://hub.docker.com/r/{owner}/{hub_slug}",
        "ghcr_ref": f"ghcr.io/{owner}/{hub_slug}",
        "ghcr_url": f"https://github.com/{full_name}/pkgs/container/{hub_slug}",
        "gitlab_ref": gitlab_ref,
        "gitlab_url": gitlab_url,
        "gitlab_urls": gitlab_urls,
        "gitlab_digest": gitlab_digest,
        "upstream_name": sanitize_text(parsed.get("upstream_name")),
        "upstream_version": sanitize_text(parsed.get("upstream_version")) or (rel_tag.split("-202")[0] if rel_tag else ""),
        "debian_version": sanitize_text(parsed.get("debian_version")),
        "base_os": sanitize_text(parsed.get("base_os")),
        "base_image": sanitize_text(parsed.get("base_image")),
        "architectures": parsed.get("architectures") or [],
        "sizes_mb": parsed.get("sizes_mb") or {},
        "packaging_license": sanitize_text(pkg_lic),
        "upstream_license": sanitize_text(upstream_license),
        "ci_status": ci_status,
        "ci_url": ci_url,
        "ci_updated": ci_updated,
        "ci_run_id": ci_run_id,
        "ci_rebuild_running": ci_rebuild_running,
        "build_date": sanitize_text(parsed.get("build_date")),
        "image_digest": sanitize_text(parsed.get("image_digest")),
        "ghcr_digest": sanitize_text(parsed.get("ghcr_digest")),
        "signed": bool(parsed.get("signed") or rel_signed),
        "slsa_provenance": bool(parsed.get("slsa_provenance") or rel_provenance),
        "release_provenance": rel_provenance,
        "sbom": bool(parsed.get("signed") or rel_sbom),
        "release_tag": sanitize_text(rel_tag),
        "release_url": rel_url,
        "fixable_critical_high": parsed.get("fixable_critical_high") if "fixable_critical_high" in parsed else None,
        "unfixed_cve_count": parsed.get("unfixed_cve_count") if "unfixed_cve_count" in parsed else None,
        "scorecard_score": sc_score,
        "scorecard_date": sc_date,
        "scorecard_url": f"https://scorecard.dev/viewer/?uri=github.com/{full_name}",
        "bestpractices_id": bp_id,
        "bestpractices_level": bp_level,
        "bestpractices_url": f"{BEST_PRACTICES_BASE}/en/projects/{bp_id}" if bp_id else "",
        "runtime_mode": runtime_mode,
        "runtime_user": sanitize_text(runtime_user),
    }


CATALOG_CSS = """
:root{color-scheme:dark;--bg:#0b1020;--surface:#121a2f;--surface-2:#18233f;--border:#253457;--text:#e6edf7;--muted:#93a4c3;--accent:#60a5fa;--ok-bg:rgba(34,197,94,.14);--ok-fg:#4ade80;--warn-bg:rgba(250,204,21,.14);--warn-fg:#facc15;--fail-bg:rgba(248,113,113,.16);--fail-fg:#f87171;--info-bg:rgba(96,165,250,.14);--info-fg:#93c5fd;--acc-bg:rgba(167,139,250,.16);--acc-fg:#c4b5fd;--muted-bg:rgba(148,163,184,.14)}
@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){color-scheme:light;--bg:#f6f8fc;--surface:#fff;--surface-2:#f1f5fb;--border:#d9e2ef;--text:#0f172a;--muted:#475569;--accent:#1d4ed8;--ok-bg:#dcfce7;--ok-fg:#166534;--warn-bg:#fef9c3;--warn-fg:#854d0e;--fail-bg:#fee2e2;--fail-fg:#991b1b;--info-bg:#dbeafe;--info-fg:#1e40af;--acc-bg:#ede9fe;--acc-fg:#5b21b6;--muted-bg:#e2e8f0}}
:root[data-theme="light"]{color-scheme:light;--bg:#f6f8fc;--surface:#fff;--surface-2:#f1f5fb;--border:#d9e2ef;--text:#0f172a;--muted:#475569;--accent:#1d4ed8;--ok-bg:#dcfce7;--ok-fg:#166534;--warn-bg:#fef9c3;--warn-fg:#854d0e;--fail-bg:#fee2e2;--fail-fg:#991b1b;--info-bg:#dbeafe;--info-fg:#1e40af;--acc-bg:#ede9fe;--acc-fg:#5b21b6;--muted-bg:#e2e8f0}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.skip-link{position:absolute;left:-9999px;top:0;background:#1d4ed8;color:#fff;padding:.5rem .9rem;border-radius:0 0 8px 0;font-weight:600;z-index:100}
.skip-link:focus{left:0}
.wrap{max-width:1380px;margin:0 auto;padding:2rem 1.25rem 3rem}
header{margin-bottom:1.75rem}
.eco-nav{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin-bottom:1rem}
.eco-link{display:inline-flex;align-items:center;padding:.35rem .75rem;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.82rem;font-weight:600;line-height:1.25;text-decoration:none;transition:border-color .15s ease,background-color .15s ease}
.eco-link:hover{border-color:var(--accent);background:var(--surface-2);color:var(--text);text-decoration:none}
.eco-link.eco-cta{border-color:var(--accent);background:var(--info-bg);color:var(--text)}
.eco-link.eco-cta:hover{border-color:var(--accent);background:var(--surface-2);color:var(--text)}
.eco-theme-btn{margin-left:auto;cursor:pointer;font-family:inherit}
h1{margin:0 0 .4rem;font-size:1.85rem;letter-spacing:-.02em}
.lead{margin:0;color:var(--muted);max-width:none;text-wrap:pretty}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.85rem;margin:1.5rem 0}
.kpi{min-width:0;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.95rem 1.1rem}
.kpi-num{font-size:1.6rem;font-weight:700;letter-spacing:-.02em;white-space:nowrap}
.kpi-lbl{font-size:.82rem;color:var(--muted);margin-top:.15rem;text-wrap:balance}
.toolbar{display:flex;flex-wrap:wrap;gap:.65rem;align-items:center;margin-bottom:1rem}
.search{flex:1 1 260px;padding:.55rem .85rem;border-radius:8px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.95rem}
.chip{padding:.45rem .8rem;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.84rem;cursor:pointer}
.chip.active{background:#1d4ed8;border-color:#1d4ed8;color:#fff}
.table-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow-x:auto;contain:layout style}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th,td{padding:.65rem .42rem;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:var(--surface-2);white-space:nowrap}
tr:last-child td{border-bottom:none}
.img-row:nth-of-type(n+8){content-visibility:auto;contain-intrinsic-size:auto 96px}
.img-title{display:flex;align-items:center;gap:.5rem;font-weight:600;font-size:.98rem;white-space:nowrap}
.desc{color:var(--muted);font-size:.8rem;margin-top:.2rem;max-width:38ch}
.links{font-size:.78rem;color:var(--muted);margin-top:.25rem;max-width:44ch}
p code,li code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em;color:var(--text);background:var(--surface-2);border:1px solid var(--border);border-radius:4px;padding:.05rem .3rem;white-space:nowrap}
a code{color:var(--accent)}
.policy-item code,.tier-card code{background:var(--bg)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.84rem}
.sub{display:block;font-size:.76rem;color:var(--muted);margin-top:.15rem}
.nowrap{white-space:nowrap}
.pill{display:inline-block;padding:.12rem .42rem;border-radius:999px;font-size:.71rem;font-weight:600;white-space:nowrap;margin:.08rem .1rem .08rem 0}
.pill.ok{background:var(--ok-bg);color:var(--ok-fg)}
.pill.warn{background:var(--warn-bg);color:var(--warn-fg)}
.pill.fail{background:var(--fail-bg);color:var(--fail-fg)}
.pill.info{background:var(--info-bg);color:var(--info-fg)}
.pill.accent{background:var(--acc-bg);color:var(--acc-fg)}
.pill.muted{background:var(--muted-bg);color:var(--muted)}
.wrap-pills{min-width:98px}
.btn-verify,.btn-copy{padding:.2rem .55rem;border-radius:6px;border:1px solid var(--border);background:var(--surface-2);color:var(--text);font-size:.74rem;cursor:pointer}
.btn-verify:hover,.btn-copy:hover{border-color:var(--accent)}
.btn-copy.copied{background:var(--ok-bg);color:var(--ok-fg);border-color:var(--ok-fg)}
.detail-row td{background:var(--surface-2);padding:.9rem 1rem}
.detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:.85rem}
.detail-head{display:flex;align-items:center;justify-content:space-between;gap:.5rem;margin-bottom:.35rem}
.detail-label{font-size:.76rem;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.result-count{font-size:.82rem;color:var(--muted);margin-left:auto;white-space:nowrap}
pre{margin:0;padding:.65rem .75rem;background:var(--bg);border:1px solid var(--border);border-radius:8px;overflow-x:auto;font-size:.78rem}
.policy-card{margin-top:1.75rem;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.25rem 1.35rem;content-visibility:auto;contain-intrinsic-size:auto 360px}
.policy-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem .75rem;margin-bottom:.7rem}
.policy-head h2{margin:0;font-size:1.15rem;letter-spacing:-.01em}
.policy-lead{margin:0 0 1rem;color:var(--muted);font-size:.9rem;max-width:none;text-wrap:pretty}
.policy-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.85rem;margin-bottom:1rem}
.policy-item{min-width:0;background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:.95rem 1.05rem}
.policy-title{font-weight:600;font-size:.92rem;margin-bottom:.4rem;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.35rem .6rem}
.policy-desc{font-size:.83rem;color:var(--muted);margin:0;line-height:1.5;text-wrap:pretty}
.policy-note{font-size:.83rem;color:var(--muted);margin:0;line-height:1.5;text-wrap:pretty}
.policy-card a{text-decoration:underline;text-underline-offset:2px}
.commercial-card{margin-top:1.75rem;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.25rem 1.35rem;content-visibility:auto;contain-intrinsic-size:auto 480px}
.commercial-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem .75rem;margin-bottom:.7rem}
.commercial-head h2{margin:0;font-size:1.15rem;letter-spacing:-.01em}
.commercial-lead{margin:0 0 1rem;color:var(--muted);font-size:.9rem;max-width:none;text-wrap:pretty}
.commercial-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.85rem;margin-bottom:1rem}
.tier-card{min-width:0;display:flex;flex-direction:column;background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:1.05rem 1.1rem}
.tier-card.tier-featured{border-color:var(--accent);box-shadow:inset 0 2px 0 0 var(--accent)}
.tier-top{display:flex;flex-direction:column;align-items:flex-start;gap:.45rem;margin-bottom:.45rem}
.tier-top h3{margin:0;font-size:.95rem;font-weight:700;letter-spacing:-.01em;line-height:1.25}
.tier-price{font-size:1.45rem;font-weight:700;letter-spacing:-.02em;margin-bottom:.55rem}
.tier-unit{font-size:.8rem;font-weight:500;color:var(--muted)}
.tier-list{margin:0 0 1rem;padding-left:1.1rem;font-size:.82rem;color:var(--muted);flex:1}
.tier-list li{margin-bottom:.4rem;line-height:1.45;text-wrap:pretty}
.tier-list li:last-child{margin-bottom:0}
.tier-list strong{color:var(--text)}
.tier-list a,.commercial-note a{text-decoration:underline;text-underline-offset:2px}
.tier-actions{display:grid;grid-template-columns:1fr;gap:.45rem;margin-top:auto}
.btn-cta,.btn-cta-secondary{display:inline-flex;align-items:center;justify-content:center;width:100%;padding:.48rem .85rem;min-height:38px;border-radius:8px;font-size:.8rem;font-weight:600;line-height:1.25;white-space:nowrap;text-decoration:none;transition:border-color .15s ease,background-color .15s ease}
.btn-cta{background:#1d4ed8;border:1px solid #1d4ed8;color:#fff}
.btn-cta:hover{background:#2563eb;border-color:#2563eb;color:#fff;text-decoration:none}
.btn-cta-secondary{background:var(--surface);border:1px solid var(--border);color:var(--text)}
.btn-cta-secondary:hover{border-color:var(--accent);background:var(--bg);color:var(--text);text-decoration:none}
.pay-bar{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:.9rem 1.05rem;margin-bottom:1rem;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:.85rem}
.pay-block{min-width:0;display:flex;flex-direction:column;gap:.45rem}
.pay-block+.pay-block{border-left:1px solid var(--border);padding-left:.85rem}
.pay-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.35rem .5rem}
.pay-head h3{margin:0;font-size:.9rem;font-weight:700;letter-spacing:-.01em;line-height:1.25}
.pay-desc,.pay-warn{margin:0;font-size:.8rem;color:var(--muted);line-height:1.45;text-wrap:pretty}
.pay-bar a:not(.btn-cta):not(.btn-cta-secondary){text-decoration:underline;text-underline-offset:2px}
.pay-actions{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin-top:auto}
.pay-cta{width:auto;padding:.42rem .95rem;min-height:36px}
.pay-addr-row{display:flex;align-items:center;gap:.5rem;min-width:0}
.pay-addr{flex:1 1 auto;min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.78rem;color:var(--text);background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:.4rem .6rem;white-space:normal;overflow-wrap:anywhere;word-break:break-all;line-height:1.35}
.btn-copy-addr{flex:0 0 auto;padding:.4rem .75rem;min-height:34px;font-size:.78rem;font-weight:600;background:var(--surface)}
.commercial-note{font-size:.83rem;color:var(--muted);margin:0;line-height:1.5;text-wrap:pretty}
footer{margin-top:2rem;padding-top:1.1rem;border-top:1px solid var(--border);color:var(--muted);font-size:.83rem;display:flex;flex-direction:column;gap:.45rem;text-wrap:pretty}
.lead a,.links a,footer a{text-decoration:underline;text-underline-offset:2px}
.links a,footer a{white-space:nowrap}
.back-to-top{position:fixed;right:18px;bottom:18px;z-index:90;display:inline-flex;align-items:center;justify-content:center;width:44px;height:44px;border-radius:10px;background:var(--surface-2);border:1px solid var(--border);color:var(--accent);box-shadow:0 8px 20px rgba(0,0,0,.35);opacity:0;visibility:hidden;pointer-events:none;transition:opacity .45s ease,visibility .45s ease,background-color .2s ease,border-color .2s ease,color .2s ease,transform .2s ease}
.back-to-top.is-visible{opacity:1;visibility:visible;pointer-events:auto}
.back-to-top:hover{background:var(--surface);border-color:var(--accent);color:var(--text);text-decoration:none;transform:translateY(-2px)}
@media (max-width:1220px){.commercial-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:720px){.wrap{padding:1.25rem .85rem 2.25rem}.eco-link{min-height:36px}.eco-theme-btn{margin-left:0}h1{font-size:1.5rem}.kpis{grid-template-columns:repeat(2,minmax(0,1fr));gap:.65rem}.kpi:last-child:nth-child(odd){grid-column:1/-1}.search{flex:1 1 100%}.chip{min-height:36px}.result-count{width:100%;margin-left:0}.policy-card,.commercial-card{padding:1rem}.policy-grid,.commercial-grid,.pay-bar{grid-template-columns:1fr}.pay-block+.pay-block{border-left:none;border-top:1px solid var(--border);padding-left:0;padding-top:.85rem}.btn-cta,.btn-cta-secondary{min-height:42px}.pay-cta{width:100%}.pay-addr-row{flex-wrap:wrap}.pay-addr{flex:1 1 100%}.btn-copy-addr{min-height:38px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
""".strip()

NOT_FOUND_CSS = (
    ":root{color-scheme:dark;--bg:#0b1020;--surface:#121a2f;--border:#253457;--text:#e6edf7;--muted:#93a4c3;--accent:#60a5fa}"
    "@media (prefers-color-scheme:light){:root:not([data-theme=\"dark\"]){color-scheme:light;--bg:#f6f8fc;--surface:#fff;--border:#d9e2ef;--text:#0f172a;--muted:#475569;--accent:#1d4ed8}}"
    ":root[data-theme=\"light\"]{color-scheme:light;--bg:#f6f8fc;--surface:#fff;--border:#d9e2ef;--text:#0f172a;--muted:#475569;--accent:#1d4ed8}"
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;"
    "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Inter,sans-serif;background:var(--bg);color:var(--text)}"
    ".card{max-width:480px;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:2rem;text-align:center}"
    "h1{margin:0 0 .5rem;font-size:1.6rem}p{color:var(--muted);margin:0 0 1.25rem}"
    "a{display:inline-block;padding:.55rem 1rem;border-radius:8px;background:#1d4ed8;color:#fff;text-decoration:none;font-weight:600}"
    "a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}"
)

THEME_INIT_JS = (
    '(function(){const k="fnx-theme",r=document.documentElement;'
    'function c(){try{const p=document.cookie?document.cookie.split(";"):[];'
    'for(let i=0;i<p.length;i++){const s=p[i].trim();if(s.indexOf(k+"=")===0){'
    'const v=decodeURIComponent(s.slice(k.length+1));if(v==="light"||v==="dark")return v}}'
    '}catch(_e){}return null}'
    'let t=c();if(!t){try{const l=localStorage.getItem(k);if(l==="light"||l==="dark")t=l}catch(_e){}}'
    'if(t)r.dataset.theme=t})();'
)

CATALOG_JS = (
    '(function(){const TK="fnx-theme",root=document.documentElement,tBtn=document.getElementById("theme-toggle"),'
    'mq=window.matchMedia("(prefers-color-scheme: light)");'
    'function rdCk(){try{const p=document.cookie?document.cookie.split(";"):[];'
    'for(let i=0;i<p.length;i++){const s=p[i].trim();if(s.indexOf(TK+"=")===0){'
    'const v=decodeURIComponent(s.slice(TK.length+1));if(v==="light"||v==="dark")return v}}'
    '}catch(_e){}return null}'
    'function rdSv(){const c=rdCk();if(c)return c;try{const l=localStorage.getItem(TK);'
    'if(l==="light"||l==="dark")return l}catch(_e){}return null}'
    'function wrSv(th){try{localStorage.setItem(TK,th)}catch(_e){}'
    'try{let c=TK+"="+encodeURIComponent(th)+"; Path=/; Max-Age=31536000; SameSite=Lax";'
    'const h=location.hostname.toLowerCase();'
    'if(h==="fnxlabs.net.ar"||h.endsWith(".fnxlabs.net.ar"))c+="; Domain=.fnxlabs.net.ar";'
    'if(location.protocol==="https:")c+="; Secure";document.cookie=c}catch(_e){}}'
    'function curTh(){const s=rdSv();return s||(mq.matches?"light":"dark")}'
    'function syncBtn(th){if(!tBtn)return;const isL=th==="light";tBtn.textContent=isL?"Dark":"Light";'
    'tBtn.setAttribute("aria-label",isL?"Switch to dark theme":"Switch to light theme");'
    'tBtn.setAttribute("aria-pressed",String(isL))}'
    'function apTh(th,sv){root.dataset.theme=th;if(sv)wrSv(th);syncBtn(th)}'
    'const initSv=rdSv();if(initSv)apTh(initSv,false);else syncBtn(curTh());'
    'if(tBtn){tBtn.addEventListener("click",function(){apTh((root.dataset.theme||curTh())==="light"?"dark":"light",true)})}'
    'document.addEventListener("visibilitychange",function(){if(document.visibilityState!=="visible")return;'
    'const s=rdSv();if(s&&s!==root.dataset.theme)apTh(s,false)});'
    'if(mq.addEventListener){mq.addEventListener("change",function(){if(!rdSv()){delete root.dataset.theme;syncBtn(curTh())}})}'
    'let activeFilter="all";const q=document.getElementById("q"),countEl=document.getElementById("result-count"),'
    'toolbar=document.querySelector(".toolbar"),tbody=document.getElementById("rows");let rows=null;'
    'function getRows(){return rows||(rows=tbody.querySelectorAll("tr.img-row"))}'
    'function copyText(cBtn,text){if(!text)return;const done=function(){cBtn.textContent="Copied";'
    'cBtn.classList.add("copied");window.setTimeout(function(){cBtn.textContent="Copy";cBtn.classList.remove("copied")},1600)};'
    'if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(text).then(done).catch(function(){})}'
    'function apply(){const term=(q.value||"").trim().toLowerCase(),list=getRows();let shown=0;'
    'for(let i=0;i<list.length;i++){const tr=list[i],detBtn=tr.querySelector(".btn-verify"),'
    'det=detBtn?document.getElementById(detBtn.dataset.target):null;let ok=true;'
    'if(term&&!(tr.dataset.name.includes(term)||tr.dataset.desc.includes(term)))ok=false;'
    'if(activeFilter==="passing"&&tr.dataset.ci!=="success")ok=false;'
    'if(activeFilter==="signed"&&tr.dataset.signed!=="1")ok=false;'
    'if(activeFilter==="multi"&&tr.dataset.multi!=="1")ok=false;'
    'if(activeFilter==="zero"&&tr.dataset.zero!=="1")ok=false;'
    'if(activeFilter==="oss"&&tr.dataset.oss!=="1")ok=false;'
    'if(activeFilter==="rootless"&&tr.dataset.runtime!=="rootless")ok=false;'
    'tr.hidden=!ok;if(ok)shown+=1;if(!ok&&det){det.hidden=true;if(detBtn)detBtn.setAttribute("aria-expanded","false")}}'
    'if(countEl)countEl.textContent="Showing "+shown+" of "+list.length+" repositories"}'
    'q.addEventListener("input",apply);'
    'document.addEventListener("keydown",function(ev){if(ev.key==="/"&&document.activeElement!==q&&!ev.ctrlKey&&!ev.metaKey&&!ev.altKey){'
    'const tag=(document.activeElement&&document.activeElement.tagName)||"";if(tag!=="INPUT"&&tag!=="TEXTAREA"){ev.preventDefault();q.focus()}}'
    'else if(ev.key==="Escape"&&document.activeElement===q&&q.value){q.value="";apply()}});'
    'toolbar.addEventListener("click",function(ev){const btn=ev.target.closest(".chip");if(!btn)return;'
    'toolbar.querySelectorAll(".chip").forEach(function(c){c.classList.remove("active")});'
    'btn.classList.add("active");activeFilter=btn.dataset.filter;apply()});'
    'document.addEventListener("click",function(ev){const vBtn=ev.target.closest(".btn-verify");'
    'if(vBtn){const det=document.getElementById(vBtn.dataset.target);if(!det)return;const next=!det.hidden;'
    'det.hidden=next;vBtn.setAttribute("aria-expanded",String(!next));return}'
    'const cBtn=ev.target.closest(".btn-copy");if(cBtn){if(cBtn.dataset.copy){copyText(cBtn,cBtn.dataset.copy);return}'
    'const box=cBtn.closest(".detail-head");const pre=box&&box.nextElementSibling;'
    'const code=pre?pre.querySelector("code"):null;if(code)copyText(cBtn,code.textContent||"")}});'
    'const btt=document.querySelector(".back-to-top");if(btt){const show=function(){btt.classList.toggle("is-visible",window.scrollY>100)};'
    'window.addEventListener("scroll",show,{passive:true});'
    'window.addEventListener("pageshow",function(ev){if(ev.persisted)window.requestAnimationFrame(show)},{passive:true});'
    'window.requestAnimationFrame(show);const rm=window.matchMedia("(prefers-reduced-motion: reduce)");let raf=0;'
    'const stop=function(){if(raf){cancelAnimationFrame(raf);raf=0}};'
    '["wheel","touchstart","keydown"].forEach(function(t){window.addEventListener(t,stop,{passive:true})});'
    'btt.addEventListener("click",function(ev){ev.preventDefault();stop();const from=window.scrollY;'
    'if(rm.matches||from===0){window.scrollTo({top:0,behavior:"instant"});return}'
    'const start=performance.now(),dur=1200;const step=function(now){const p=Math.min((now-start)/dur,1),'
    'e=p===0?0:p===1?1:p<.5?Math.pow(2,20*p-10)/2:(2-Math.pow(2,10-20*p))/2;'
    'window.scrollTo({top:from*(1-e),behavior:"instant"});if(p<1)raf=requestAnimationFrame(step);else raf=0};'
    'raf=requestAnimationFrame(step)})}})();'
)

CATALOG_META_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; font-src 'none'; connect-src 'self'; base-uri 'self'; "
    "form-action 'none'; object-src 'none'; script-src-attr 'none'; style-src-attr 'none'; "
    "upgrade-insecure-requests"
)


def _asset_ver(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()[:12]


def write_static_assets(out_dir: pathlib.Path) -> None:
    """Write external same-origin CSS and JS bundles for strict hash-free CSP."""
    _atomic_write_text(out_dir / "catalog.css", CATALOG_CSS + "\n")
    _atomic_write_text(out_dir / "404.css", NOT_FOUND_CSS + "\n")
    _atomic_write_text(out_dir / "theme-init.js", THEME_INIT_JS + "\n")
    _atomic_write_text(out_dir / "catalog.js", CATALOG_JS + "\n")


def render_html(catalog: dict[str, Any]) -> str:
    items = catalog["images"]
    summary = catalog["summary"]
    gen_at = html.escape(catalog["generated_at_utc"])
    running = int(summary.get("rebuilds_running") or 0)
    rebuild_note = (
        f" ({running} daily rebuild{'s' if running != 1 else ''} running; status shows the last completed run)"
        if running
        else ""
    )
    retention_sched = (catalog.get("retention_policy") or {}).get("schedule") or {}
    raw_cadence = str(retention_sched.get("cadence") or "Sundays 03:00-06:15 UTC")
    retention_cadence = html.escape(raw_cadence)

    rows_html: list[str] = []
    for idx, item in enumerate(items):
        name_esc = html.escape(item["name"])
        desc_esc = html.escape(item["description"] or "Hardened Debian 13 container image")
        repo_url = html.escape(_safe_https_url(item.get("repo_url"), f"https://github.com/{catalog['owner']}/{item['repo_name']}"))
        hub_url = html.escape(_safe_https_url(item.get("hub_url"), f"https://hub.docker.com/u/{catalog['owner']}"))
        ghcr_url = html.escape(_safe_https_url(item.get("ghcr_url"), f"https://github.com/{catalog['owner']}?tab=packages"))
        gitlab_url = html.escape(
            _safe_https_url(
                item.get("gitlab_url"),
                f"https://gitlab.com/{catalog['owner']}/containers/container_registry",
            )
        )
        rel_url = html.escape(_safe_https_url(item.get("release_url"), f"https://github.com/{catalog['owner']}/{item['repo_name']}/releases"))
        ci_url = html.escape(_safe_https_url(item.get("ci_url"), f"https://github.com/{catalog['owner']}/{item['repo_name']}/actions"))
        sc_url = html.escape(_safe_https_url(item.get("scorecard_url"), f"https://scorecard.dev/viewer/?uri=github.com/{catalog['owner']}/{item['repo_name']}"))

        ver_esc = html.escape(item["upstream_version"] or "-")
        if item["debian_version"]:
            deb_esc = f"Debian {html.escape(item['debian_version'])}"
        elif item.get("base_os"):
            deb_esc = html.escape(item["base_os"])
        elif item.get("base_image") and "ubuntu" in item["base_image"].lower():
            deb_esc = html.escape(item["base_image"].split("@", 1)[0])
        else:
            deb_esc = "Debian 13"
        arches = item["architectures"] or []
        arch_short = " | ".join(a.replace("linux/", "") for a in arches) if arches else "amd64"
        multi = len(arches) >= 2

        ci = item["ci_status"]
        if ci == "success":
            ci_badge = f'<a class="pill ok" href="{ci_url}" target="_blank" rel="noopener noreferrer">passing</a>'
        elif ci == "failure":
            ci_badge = f'<a class="pill fail" href="{ci_url}" target="_blank" rel="noopener noreferrer">failing</a>'
        else:
            ci_badge = f'<a class="pill muted" href="{ci_url}" target="_blank" rel="noopener noreferrer">N/A</a>'
        if item.get("ci_updated"):
            ci_badge += f'<span class="sub nowrap">{html.escape(item["ci_updated"][:10])}</span>'
        if item.get("ci_rebuild_running"):
            ci_badge += '<span class="sub">rebuild running</span>'

        fixable = item["fixable_critical_high"]
        unfixed = item["unfixed_cve_count"]
        if fixable is None:
            cve_html = '<span class="pill muted">N/A</span>'
            zero_fix = False
        elif fixable == 0:
            zero_fix = True
            unfix_note = f'<span class="sub nowrap">{unfixed} upstream-unfixed</span>' if unfixed is not None else ""
            cve_html = f'<span class="pill ok">0 fixable (all sev)</span>{unfix_note}'
        else:
            zero_fix = False
            cve_html = f'<span class="pill fail">{fixable} fixable</span>'

        sc_parts: list[str] = []
        if item["signed"]:
            sc_parts.append('<span class="pill accent">Cosign OIDC</span>')
        if item["slsa_provenance"]:
            sc_parts.append('<span class="pill ok">SLSA L3</span>')
        if item["sbom"]:
            sc_parts.append('<span class="pill info">SBOM</span>')
        if item["ghcr_digest"]:
            sc_parts.append('<span class="pill info">Hub + GHCR + GitLab</span>')
        if not sc_parts:
            sc_parts.append('<span class="pill muted">N/A</span>')
        supply_html = " ".join(sc_parts)

        sc_val = item["scorecard_score"]
        if sc_val is not None:
            sc_cls = "ok" if sc_val >= 8.0 else ("info" if sc_val >= 6.5 else "warn")
            scorecard_html = (
                f'<a class="pill {sc_cls}" href="{sc_url}" target="_blank" rel="noopener noreferrer" '
                f'aria-label="OpenSSF Scorecard {sc_val:.1f} out of 10">Scorecard {sc_val:.1f}</a>'
            )
        else:
            scorecard_html = f'<a class="pill muted" href="{sc_url}" target="_blank" rel="noopener noreferrer">Scorecard N/A</a>'
        bp_level = item.get("bestpractices_level") or ""
        bp_url = _safe_https_url(item.get("bestpractices_url"), "")
        if bp_url and bp_level:
            bp_cls = "ok" if bp_level in ("passing", "silver", "gold") else "muted"
            scorecard_html += (
                f' <a class="pill {bp_cls}" href="{html.escape(bp_url)}" target="_blank" '
                f'rel="noopener noreferrer">Best Practices: {html.escape(bp_level)}</a>'
            )
        else:
            scorecard_html += ' <span class="pill muted">Best Practices: unregistered</span>'

        pkg_lic = html.escape(item["packaging_license"] or "MIT")
        up_lic_raw = item["upstream_license"] or "see repo"
        is_oss = "proprietary" not in up_lic_raw.lower()
        up_lic = html.escape(up_lic_raw)
        up_pill = (
            f'<span class="pill muted">up: {up_lic}</span>'
            if is_oss
            else f'<span class="pill warn">up: {up_lic} (wrapper)</span>'
        )
        lic_html = f'<span class="pill info">pkg: {pkg_lic}</span> {up_pill}'

        digest_ref = item["ghcr_digest"] or item["image_digest"] or f"{item['ghcr_ref']}:latest"
        sha_suffix = (
            "@" + item["image_digest"].split("@", 1)[1]
            if "@" in (item.get("image_digest") or "")
            else ":latest"
        )
        gitlab_ref = item.get("gitlab_ref") or (
            f"registry.gitlab.com/{catalog['owner']}/containers/{item['image'].split('/', 1)[-1]}"
        )
        gitlab_digest_ref = item.get("gitlab_digest") or (gitlab_ref + sha_suffix)
        verify_cmd = (
            f"cosign verify \\\n"
            f'  --certificate-identity-regexp="^https://github\\.com/dgcosenza/{item["repo_name"]}/\\.github/workflows/daily\\.yml@refs/heads/main$" \\\n'
            f'  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \\\n'
            f"  {digest_ref}\n"
            f"# Identical digest also verifiable on Docker Hub and GitLab:\n"
            f"# {item['image_digest'] or (item['image'] + ':latest')}\n"
            f"# {gitlab_digest_ref}"
        )
        attest_cmd = f"gh attestation verify oci://{digest_ref} --owner dgcosenza"
        pull_cmd = (
            f"docker pull {item['image_digest'] or (item['image'] + ':latest')}\n"
            f"docker pull {item['ghcr_digest'] or (item['ghcr_ref'] + ':latest')}\n"
            f"docker pull {gitlab_digest_ref}"
        )

        sizes = item.get("sizes_mb") or {}
        size_line = ", ".join(
            f'<span class="nowrap">{html.escape(str(k))}: {html.escape(str(v))} MB</span>' for k, v in sizes.items()
        )
        size_sub = f'<span class="sub">{size_line}</span>' if size_line else ""
        bdate = html.escape(item["build_date"] or "-")
        rt_mode = str(item.get("runtime_mode") or "root")
        rt_user = str(item.get("runtime_user") or "")
        rt_short = short_runtime_user(rt_user)
        if rt_mode == "rootless":
            rt_lbl = f"Rootless ({rt_short})" if rt_short else "Rootless"
            rt_pill = (
                f'<div class="sub"><span class="pill ok" '
                f'title="Runs natively as non-root OCI user {html.escape(rt_user or "non-root")}">'
                f'{html.escape(rt_lbl)}</span></div>'
            )
        elif rt_mode == "drops-privileges":
            rt_pill = (
                '<div class="sub"><span class="pill info" '
                'title="Starts as root for init/bind, drops privileges to non-root">Drops privs</span></div>'
            )
        else:
            rt_pill = (
                '<div class="sub"><span class="pill warn" '
                'title="Requires root privileges at runtime">Root</span></div>'
            )

        hub_imgs = item.get("hub_images") or []
        gl_urls_map = item.get("gitlab_urls") if isinstance(item.get("gitlab_urls"), dict) else {}
        if len(hub_imgs) > 1:
            owner_name = catalog["owner"]
            repo_name_esc = html.escape(item["repo_name"])
            hub_links = " / ".join(
                f'<a href="https://hub.docker.com/r/{html.escape(owner_name)}/{html.escape(h)}" target="_blank" rel="noopener noreferrer">{html.escape(h)}</a>'
                for h in hub_imgs
            )
            ghcr_links = " / ".join(
                f'<a href="https://github.com/{html.escape(owner_name)}/{repo_name_esc}/pkgs/container/{html.escape(h)}" target="_blank" rel="noopener noreferrer">{html.escape(h)}</a>'
                for h in hub_imgs
            )
            gl_links = " / ".join(
                f'<a href="{html.escape(_safe_https_url(gl_urls_map.get(h), gitlab_url))}" target="_blank" rel="noopener noreferrer">{html.escape(h)}</a>'
                for h in hub_imgs
            )
            hub_link_html = f"Docker Hub ({hub_links})"
            ghcr_link_html = f"GHCR ({ghcr_links})"
            gl_link_html = f"GitLab ({gl_links})"
        else:
            dh_pulls_row = int(item.get("dockerhub_pulls") or 0)
            ghcr_pulls_row = int(item.get("ghcr_pulls") or 0)
            hub_title = f' title="Docker Hub: {dh_pulls_row:,} pulls"' if dh_pulls_row > 0 else ""
            ghcr_title = f' title="GHCR: {ghcr_pulls_row:,} pulls"' if ghcr_pulls_row > 0 else ""
            hub_link_html = f'<a href="{hub_url}" target="_blank" rel="noopener noreferrer"{hub_title}>Docker Hub</a>'
            ghcr_link_html = f'<a href="{ghcr_url}" target="_blank" rel="noopener noreferrer"{ghcr_title}>GHCR</a>'
            gl_link_html = f'<a href="{gitlab_url}" target="_blank" rel="noopener noreferrer">GitLab</a>'

        gh_stars = int(item.get("github_stars") or 0)
        dh_stars = int(item.get("dockerhub_stars") or 0)
        row_stars = gh_stars + dh_stars
        star_pill = (
            f'<span class="pill warn" title="GitHub: {gh_stars} · Docker Hub: {dh_stars}" '
            f'aria-label="{row_stars} stars (GitHub {gh_stars}, Docker Hub {dh_stars})">&#9733; {row_stars}</span>'
            if row_stars > 0
            else ""
        )

        rows_html.append(
            f'<tr class="img-row" data-name="{name_esc.lower()}" data-desc="{desc_esc.lower()}" '
            f'data-ci="{html.escape(ci)}" data-signed="{"1" if item["signed"] else "0"}" '
            f'data-multi="{"1" if multi else "0"}" data-zero="{"1" if zero_fix else "0"}" '
            f'data-oss="{"1" if is_oss else "0"}" data-runtime="{html.escape(rt_mode)}">'
            f'<td><div class="img-title"><a href="{repo_url}" target="_blank" rel="noopener noreferrer">{name_esc}</a>'
            f'{star_pill}'
            f'<button class="btn-verify" type="button" data-target="det-{idx}" aria-expanded="false">Verify</button></div>'
            f'<div class="desc">{desc_esc}</div>'
            f'<div class="links">{hub_link_html} · {ghcr_link_html} · {gl_link_html} · '
            f'<a href="{rel_url}" target="_blank" rel="noopener noreferrer">Releases{(" (" + html.escape(item["release_tag"]) + ")") if item["release_tag"] else ""}</a></div></td>'
            f'<td><div class="mono">{ver_esc}</div><div class="sub">{deb_esc}</div><div class="sub nowrap">Built {bdate}</div>{rt_pill}</td>'
            f'<td><div class="mono">{html.escape(arch_short)}</div>{size_sub}</td>'
            f'<td>{ci_badge}</td><td>{cve_html}</td>'
            f'<td class="wrap-pills">{supply_html}</td>'
            f'<td class="wrap-pills">{scorecard_html}</td>'
            f'<td class="wrap-pills">{lic_html}</td></tr>'
            f'<tr id="det-{idx}" class="detail-row" hidden><td colspan="8"><div class="detail-grid">'
            f'<div><div class="detail-head"><div class="detail-label">Pinned pull (Hub · GHCR · GitLab)</div>'
            f'<button class="btn-copy" type="button" aria-label="Copy pull commands for {name_esc}">Copy</button></div>'
            f'<pre><code>{html.escape(pull_cmd)}</code></pre></div>'
            f'<div><div class="detail-head"><div class="detail-label">Cosign OIDC verification</div>'
            f'<button class="btn-copy" type="button" aria-label="Copy Cosign verification command for {name_esc}">Copy</button></div>'
            f'<pre><code>{html.escape(verify_cmd)}</code></pre></div>'
            f'<div><div class="detail-head"><div class="detail-label">SLSA Build L3 provenance verification</div>'
            f'<button class="btn-copy" type="button" aria-label="Copy SLSA attestation command for {name_esc}">Copy</button></div>'
            f'<pre><code>{html.escape(attest_cmd)}</code></pre></div>'
            f'</div></td></tr>'
        )

    css_ver = _asset_ver(CATALOG_CSS)
    init_ver = _asset_ver(THEME_INIT_JS)
    js_ver = _asset_ver(CATALOG_JS)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{CATALOG_META_CSP}">
  <meta name="referrer" content="strict-origin-when-cross-origin">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>FNX Labs Container Image Catalog - Daniel G. Cosenza</title>
  <meta name="author" content="Daniel G. Cosenza from FNX Labs">
  <meta name="robots" content="index, follow">
  <meta name="description" content="Hardened, daily-rebuilt Debian 13 container images with Cosign OIDC signatures, SLSA Build L3 provenance, SBOMs, and zero fixable CVEs of any severity.">
  <meta property="og:type" content="website">
  <meta property="og:url" content="https://catalog.fnxlabs.net.ar/">
  <meta property="og:title" content="FNX Labs Container Image Catalog - Daniel G. Cosenza">
  <meta property="og:description" content="Hardened, daily-rebuilt Debian 13 container images with Cosign OIDC signatures, SLSA Build L3 provenance, SBOMs, and zero fixable CVEs of any severity.">
  <meta property="og:image" content="https://catalog.fnxlabs.net.ar/og-image.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="FNX Labs Container Image Catalog - Hardened Debian 13 Container Images">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:site" content="@dgcosenza">
  <meta name="twitter:title" content="FNX Labs Container Image Catalog - Daniel G. Cosenza">
  <meta name="twitter:description" content="Hardened, daily-rebuilt Debian 13 container images with Cosign OIDC signatures, SLSA Build L3 provenance, SBOMs, and zero fixable CVEs of any severity.">
  <meta name="twitter:image" content="https://catalog.fnxlabs.net.ar/og-image.png">
  <link rel="icon" href="favicon.ico" sizes="32x32">
  <link rel="icon" href="favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="apple-touch-icon.png">
  <link rel="canonical" href="https://catalog.fnxlabs.net.ar/">
  <meta name="theme-color" content="#0b1020" media="(prefers-color-scheme: dark)">
  <meta name="theme-color" content="#f6f8fc" media="(prefers-color-scheme: light)">
  <script type="application/ld+json">{{"@context":"https://schema.org","@type":"DataCatalog","name":"FNX Labs Container Image Catalog","url":"https://catalog.fnxlabs.net.ar/","description":"Hardened, daily-rebuilt Debian 13 container images with Cosign OIDC signatures, SLSA Build L3 provenance, SBOMs, and zero fixable CVEs.","license":"https://opensource.org/licenses/MIT","creator":{{"@type":"Person","name":"Daniel G. Cosenza","jobTitle":"IT Professional • SysAdmin • SRE • DevSecOps • Containers • Geek • Retro Gamer","url":"https://danielcosenza.com/","affiliation":{{"@type":"Organization","name":"FNX Labs","url":"https://www.fnxlabs.net.ar/"}},"sameAs":["https://danielcosenza.com/","https://www.fnxlabs.net.ar/","https://github.com/dgcosenza","https://hub.docker.com/u/dgcosenza","https://gitlab.com/dgcosenza/containers/container_registry","https://ko-fi.com/dgcosenza","https://www.patreon.com/cw/dgcosenza","https://www.paypal.me/dgcosenza","https://www.youtube.com/@DanielGCosenza","https://x.com/dgcosenza","https://www.reddit.com/user/dgcosenza/","https://www.linkedin.com/in/dgcosenza","https://www.instagram.com/dgcosenza/"]}}}}</script>
  <script src="/theme-init.js?v={init_ver}"></script>
  <link rel="stylesheet" href="/catalog.css?v={css_ver}">
</head>
<body>
  <a class="skip-link" href="#catalog">Skip to catalog</a>
  <div class="wrap">
    <header>
      <nav class="eco-nav" aria-label="FNX Labs Ecosystem">
        <a class="eco-link" href="https://www.fnxlabs.net.ar/" target="_blank" rel="noopener noreferrer">FNX Labs</a>
        <a class="eco-link" href="https://danielcosenza.com/" target="_blank" rel="noopener noreferrer">Engineering Blog</a>
        <a class="eco-link" href="https://github.com/dgcosenza" target="_blank" rel="noopener noreferrer">GitHub</a>
        <a class="eco-link" href="https://hub.docker.com/u/dgcosenza" target="_blank" rel="noopener noreferrer">Docker Hub</a>
        <a class="eco-link" href="https://github.com/dgcosenza?tab=packages" target="_blank" rel="noopener noreferrer">GHCR</a>
        <a class="eco-link" href="https://gitlab.com/dgcosenza/containers/container_registry" target="_blank" rel="noopener noreferrer">GitLab Registry</a>
        <a class="eco-link" href="#retention-policy">Retention Policy</a>
        <a class="eco-link eco-cta" href="#commercial">Commercial SLA &amp; Mirrors</a>
        <a class="eco-link" href="https://ko-fi.com/dgcosenza" target="_blank" rel="noopener noreferrer">Support on Ko-fi</a>
        <a class="eco-link" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">Custom Images &amp; Consulting</a>
        <button id="theme-toggle" class="eco-link eco-theme-btn" type="button" aria-label="Switch to light theme" aria-pressed="false">Light</button>
      </nav>
      <h1>FNX Labs Container Image Catalog</h1>
      <p class="lead">
        Hardened, daily-rebuilt Debian 13 (<code>trixie-slim</code>) container images maintained by
        <strong>Daniel G. Cosenza from FNX Labs</strong>. Every published digest is gated on
        <strong>0 fixable CVEs of any severity</strong> (Trivy + Grype on SBOM), efficiency-checked with Dive,
        keyless-signed with <strong>Cosign OIDC</strong>, attested with <strong>SPDX &amp; CycloneDX SBOMs</strong>
        and <strong>SLSA Build L3</strong> provenance, and mirrored with identical multi-arch digests to <a href="https://hub.docker.com/u/dgcosenza" target="_blank" rel="noopener noreferrer">Docker Hub</a>,
        <a href="https://github.com/dgcosenza?tab=packages" target="_blank" rel="noopener noreferrer">GHCR</a>, and
        <a href="https://gitlab.com/dgcosenza/containers/container_registry" target="_blank" rel="noopener noreferrer">GitLab Container Registry</a>
        (<a href="https://github.com/dgcosenza/dgcosenza/blob/main/IMPACT.md" target="_blank" rel="noopener noreferrer">Impact &amp; Metrics</a>).
      </p>
    </header>

    <main id="catalog">
    <section class="kpis" aria-label="Catalog summary">
      <div class="kpi"><div class="kpi-num">{summary['total_images']}</div><div class="kpi-lbl">Repositories ({summary.get('total_hub_images', summary['total_images'])} Container Images)</div></div>
      <div class="kpi"><div class="kpi-num">{summary['passing_ci']} / {summary['total_images']}</div><div class="kpi-lbl">Passing Daily CI</div></div>
      <div class="kpi"><div class="kpi-num">{summary['zero_fixable_cves']}</div><div class="kpi-lbl">Zero Fixable CVEs (All Severities)</div></div>
      <div class="kpi"><div class="kpi-num">{summary['signed_images']}</div><div class="kpi-lbl">Cosign OIDC Signed</div></div>
      <div class="kpi"><div class="kpi-num">{summary['multi_arch_images']}</div><div class="kpi-lbl">Multi-Arch (amd64 + arm64)</div></div>
      <div class="kpi"><div class="kpi-num">{summary['best_practices_passing']}</div><div class="kpi-lbl">OpenSSF Best Practices Passing</div></div>
      <div class="kpi"><div class="kpi-num">{summary.get('rootless_images', 0)} / {summary['total_images']}</div><div class="kpi-lbl">Native Rootless (+{summary.get('drops_privileges_images', 0)} drop privs)</div></div>
      <div class="kpi"><div class="kpi-num">{format_compact_count(int(summary.get('total_pulls') or (int(summary.get('dockerhub_pulls') or 0) + int(summary.get('ghcr_pulls') or 0))))}</div><div class="kpi-lbl">Pulls (Hub {format_compact_count(int(summary.get('dockerhub_pulls') or 0))} · GHCR {format_compact_count(int(summary.get('ghcr_pulls') or 0))})<span class="sub">&#9733; {summary.get('total_stars', 0)} Stars (GH {summary.get('github_stars', 0)} · Hub {summary.get('dockerhub_stars', 0)} · GL {summary.get('gitlab_stars', 0)})</span></div></div>
    </section>

    <div class="toolbar">
      <input id="q" class="search" type="search" placeholder="Filter images by name or description" title="Press / to focus" aria-label="Filter images">
      <button class="chip active" type="button" data-filter="all">All</button>
      <button class="chip" type="button" data-filter="passing">Passing CI</button>
      <button class="chip" type="button" data-filter="signed">Signed</button>
      <button class="chip" type="button" data-filter="multi">Multi-Arch</button>
      <button class="chip" type="button" data-filter="zero">0 Fixable CVEs</button>
      <button class="chip" type="button" data-filter="rootless">Rootless</button>
      <button class="chip" type="button" data-filter="oss">Pure OSS</button>
      <span id="result-count" class="result-count" aria-live="polite">Showing {summary['total_images']} of {summary['total_images']} repositories</span>
    </div>

    <div class="table-card">
      <table>
        <thead>
          <tr>
            <th scope="col">Image</th>
            <th scope="col">Version / Base</th>
            <th scope="col">Architectures</th>
            <th scope="col">Daily CI</th>
            <th scope="col">CVE Gate</th>
            <th scope="col">Supply Chain</th>
            <th scope="col">OpenSSF</th>
            <th scope="col">Licenses</th>
          </tr>
        </thead>
        <tbody id="rows">{''.join(rows_html)}</tbody>
      </table>
    </div>

    <section id="commercial" class="commercial-card" aria-labelledby="commercial-heading">
      <div class="commercial-head">
        <h2 id="commercial-heading">Commercial Support, Immutable Mirrors &amp; Custom Images</h2>
        <span class="pill accent">FNX Labs · Commercial SLA &amp; B2B Engineering</span>
      </div>
      <p class="commercial-lead">
        All {summary['total_images']} public repositories remain <strong>MIT-licensed and free to pull forever</strong>. For engineering teams requiring multi-year digest immutability, guaranteed CVE response SLAs, or hardened builds for proprietary stacks, <strong>FNX Labs</strong> delivers fixed-scope commercial options with zero vendor lock-in.
      </p>
      <div class="commercial-grid">
        <article class="tier-card">
          <div class="tier-top">
            <span class="pill ok">Free · MIT</span>
            <h3>Community</h3>
          </div>
          <div class="tier-price">$0 <span class="tier-unit">forever</span></div>
          <ul class="tier-list">
            <li><strong>{summary['total_images']} repos / {summary.get('total_hub_images', summary['total_images'])} images</strong> across Docker Hub, GHCR &amp; GitLab</li>
            <li><code>latest</code> &amp; series tags kept forever · daily <code>--no-cache</code> rebuilds</li>
            <li><strong>30-day rolling</strong> snapshot retention (<a href="#retention-policy">Retention Policy</a>)</li>
            <li>Keyless Cosign OIDC, SPDX/CycloneDX SBOM &amp; SLSA L3</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta-secondary" href="#catalog">Browse Public Images</a>
            <a class="btn-cta-secondary" href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer">RETENTION.md</a>
          </div>
        </article>
        <article class="tier-card tier-featured">
          <div class="tier-top">
            <span class="pill info">Solves 30d Pruning</span>
            <h3>Team Immutable Mirror</h3>
          </div>
          <div class="tier-price">$99 <span class="tier-unit">/ month</span></div>
          <ul class="tier-list">
            <li>Private OCI mirror retaining pinned <code>@sha256:</code> digests for <strong class="nowrap">12–24 months</strong></li>
            <li>Directly bridges the 30-day public pruning window documented in <a href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer"><code>RETENTION.md</code></a></li>
            <li>Proactive CVE &amp; upstream breaking-change advisories</li>
            <li>Preserves Cosign signatures, SBOMs &amp; SLSA L3 attestations</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta" href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Team%20Immutable%20Mirror%20(%2499%2Fmo)">Request Mirror Access</a>
            <a class="btn-cta-secondary" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">Service Details</a>
          </div>
        </article>
        <article class="tier-card">
          <div class="tier-top">
            <span class="pill accent">Up to 3 Images</span>
            <h3>Custom Hardened Image SLA</h3>
          </div>
          <div class="tier-price">$450 <span class="tier-unit">/ month</span></div>
          <ul class="tier-list">
            <li>Dedicated multi-arch (<code>amd64</code> + <code>arm64</code>) hardened builds for your stack</li>
            <li><strong>&lt;48h critical CVE rebuild SLA</strong> with blocking Trivy + Grype gates</li>
            <li>Audit-ready SPDX/CycloneDX SBOM &amp; SLSA Build L3 bundles</li>
            <li>Private OCI registry delivery &amp; direct maintainer channel</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta" href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Custom%20Hardened%20Image%20SLA%20(%24450%2Fmo)">Inquire About SLA</a>
            <a class="btn-cta-secondary" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">Service Details</a>
          </div>
        </article>
        <article class="tier-card">
          <div class="tier-top">
            <span class="pill ok">Fixed · 7–10 Days</span>
            <h3>Supply-Chain Hardening Sprint</h3>
          </div>
          <div class="tier-price">$2,900 <span class="tier-unit">fixed</span></div>
          <ul class="tier-list">
            <li>Harden up to <strong>6 of your own production images</strong> in 7–10 business days via FNX Labs</li>
            <li>Rootless Debian 13 / <code>scratch</code> refactor, 0 fixable CVEs &amp; Dive &gt;=95%</li>
            <li>Automated Cosign OIDC, SBOMs, SLSA L3 &amp; SHA-pinned CI workflows</li>
            <li>Complete handoff documentation &amp; OpenSSF Scorecard uplift</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta" href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Supply-Chain%20Hardening%20Sprint%20(%242%2C900)">Book Hardening Sprint</a>
            <a class="btn-cta-secondary" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">View All Sprints</a>
          </div>
        </article>
      </div>
      <div class="pay-bar">
        <div class="pay-block">
          <div class="pay-head">
            <h3>Sponsor via Ko-fi, Patreon or PayPal.Me</h3>
            <span class="pill info">One-time or Monthly</span>
          </div>
          <p class="pay-desc">Support daily hardened image maintenance via Ko-fi (PayPal or card), Patreon, or PayPal.Me. Direct PayPal USD invoicing is also available for commercial SLA tiers &amp; hardening sprints.</p>
          <div class="pay-actions">
            <a class="btn-cta pay-cta" href="https://ko-fi.com/dgcosenza" target="_blank" rel="noopener noreferrer">Support on Ko-fi</a>
            <a class="btn-cta-secondary pay-cta" href="https://www.patreon.com/cw/dgcosenza" target="_blank" rel="noopener noreferrer">Patreon</a>
            <a class="btn-cta-secondary pay-cta" href="https://www.paypal.me/dgcosenza" target="_blank" rel="noopener noreferrer">PayPal.Me</a>
          </div>
        </div>
        <div class="pay-block">
          <div class="pay-head">
            <h3>Crypto (USDC · USDT · BTC (BTCB) · ADA)</h3>
            <span class="pill warn">BNB Smart Chain (BEP20) only</span>
          </div>
          <div class="pay-addr-row">
            <code class="pay-addr">0x4B8b80F6718B3Fdf7a20B3F7884701877093EC51</code>
            <button class="btn-copy btn-copy-addr" type="button" data-copy="0x4B8b80F6718B3Fdf7a20B3F7884701877093EC51" aria-label="Copy BNB Smart Chain BEP20 address">Copy</button>
          </div>
          <p class="pay-warn">Send on BNB Smart Chain (BEP20) network only. Need a native BTC or native ADA address? <a href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Native%20BTC%20%2F%20ADA%20Address%20Request">Request by email</a>.</p>
        </div>
      </div>
      <p class="commercial-note">
        <strong>Direct inquiries &amp; sponsorship:</strong> <a href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Commercial%20Support%20%26%20Sponsorship">support@fnxlabs.net.ar</a> · Fixed-scope B2B engineering &amp; SLAs at <a href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">fnxlabs.net.ar/#services</a> · Zero recurring lock-in - all pipelines and Dockerfiles remain in your repositories.
      </p>
    </section>

    <section id="retention-policy" class="policy-card" aria-labelledby="retention-heading">
      <div class="policy-head">
        <h2 id="retention-heading">Image Retention &amp; Cleanup Policy</h2>
        <span class="pill info">Weekly cleanup · {retention_cadence}</span>
      </div>
      <p class="policy-lead">
        Because every repository rebuilds daily with <code>--no-cache</code> across <strong>Docker Hub</strong>, <strong>GHCR</strong>, and <strong>GitLab Container Registry</strong>, automated weekly cleanup prunes expired historical snapshots while preserving all active tags, rollback floors, multi-arch child manifests, and Cosign/SBOM/SLSA attestations.
      </p>
      <div class="policy-grid">
        <div class="policy-item">
          <div class="policy-title"><span>Floating &amp; series tags</span><span class="pill ok">Kept forever</span></div>
          <p class="policy-desc"><code>latest</code>, <code>11.8</code>, <code>12.3</code>, <code>8.4</code>, <code>8</code>, <code>2022-latest</code>, <code>nightly</code> - never deleted; updated daily after passing all security gates.</p>
        </div>
        <div class="policy-item">
          <div class="policy-title"><span>Upstream version tags</span><span class="pill ok">Current + 2 prior</span></div>
          <p class="policy-desc">Version tags (e.g. <code>35.0.4</code>, <code>2.4.0</code>, <code>qemu-v11.0.2</code>) retain at least the <strong>3 newest versions</strong> per track and minimum <strong>30 days</strong>.</p>
        </div>
        <div class="policy-item">
          <div class="policy-title"><span>Daily dated snapshots</span><span class="pill info">30 days · min 14</span></div>
          <p class="policy-desc">Date-stamped tags (<code>*-YYYYMMDD</code>) are pruned after <strong>30 days</strong>, always keeping at least the <strong>14 most recent</strong> daily builds per track.</p>
        </div>
        <div class="policy-item">
          <div class="policy-title"><span>Commit SHA &amp; untagged</span><span class="pill info">14 days · min 7</span></div>
          <p class="policy-desc">Staging tags (<code>sha-*</code>) expire after <strong>14 days</strong> (min 7 kept). Superseded untagged layers &amp; unreferenced referrers expire after <strong>14 days</strong>; live children &amp; signatures are protected.</p>
        </div>
      </div>
      <p class="policy-note">
        <strong>Consumer guidance:</strong> GitHub Releases (signed checksums, SPDX/CycloneDX SBOMs, and SLSA L3 bundles) are kept <strong>indefinitely</strong>. If you pin by immutable <code>@sha256:</code> digest for more than 30 days without rotating, mirror verified digests to a private registry or use the <a href="#commercial">Team Immutable Mirror</a> (12–24 month digest retention). Full specification: <a href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer">RETENTION.md</a> · <a href="retention-policy.json">retention-policy.json</a>.
      </p>
    </section>
    </main>

    <footer>
      <div>Maintained by <strong>Daniel G. Cosenza</strong> from <a href="https://www.fnxlabs.net.ar/" target="_blank" rel="noopener noreferrer">FNX Labs</a> · <a href="#commercial">Commercial SLA &amp; Mirrors</a> · <a href="https://ko-fi.com/dgcosenza" target="_blank" rel="noopener noreferrer">Ko-fi</a> · <a href="https://www.patreon.com/cw/dgcosenza" target="_blank" rel="noopener noreferrer">Patreon</a> · <a href="https://www.paypal.me/dgcosenza" target="_blank" rel="noopener noreferrer">PayPal.Me</a> · <a href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">B2B Services</a> · <a href="https://www.fnxlabs.net.ar/#contact" target="_blank" rel="noopener noreferrer">Contact</a> · <a href="https://danielcosenza.com/" target="_blank" rel="noopener noreferrer">danielcosenza.com</a> · Packaging licensed under MIT</div>
      <div>Snapshot {gen_at}{rebuild_note} · <a href="catalog.json">catalog.json</a> · <a href="retention-policy.json">retention-policy.json</a> · <a href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer">Retention Policy</a> · <a href=".well-known/security.txt">security.txt</a> · <a href="https://github.com/dgcosenza/dgcosenza.github.io" target="_blank" rel="noopener noreferrer">Source</a></div>
    </footer>
  </div>

  <a href="#" class="back-to-top" aria-label="Back to top" title="Back to top"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><polyline points="18 15 12 9 6 15"></polyline></svg></a>

  <script src="/catalog.js?v={js_ver}" defer></script>
</body>
</html>
"""


def _encode_png(width: int, height: int, rgb_rows: list[bytes]) -> bytes:
    """Encode an RGB8 PNG image using only Python's standard library."""
    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + row for row in rgb_rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, level=9))
        + chunk(b"IEND", b"")
    )


def _render_icon_png(size: int) -> bytes:
    """Render a crisp dark-navy FNX 'F' icon as RGB8 PNG."""
    bg = (11, 16, 32)
    fg = (96, 165, 250)
    border = (37, 52, 87)
    rows: list[bytes] = []
    for y in range(size):
        row = bytearray(size * 3)
        ny = y / size
        for x in range(size):
            nx = x / size
            # Crisp 'F' geometry matching favicon.svg (viewBox 64x64)
            in_stem = (18 / 64 <= nx < 28 / 64) and (16 / 64 <= ny < 56 / 64)
            in_top = (18 / 64 <= nx < 48 / 64) and (16 / 64 <= ny < 25 / 64)
            in_mid = (18 / 64 <= nx < 45 / 64) and (33 / 64 <= ny < 42 / 64)
            is_edge = x == 0 or y == 0 or x == size - 1 or y == size - 1
            col = fg if (in_stem or in_top or in_mid) else (border if is_edge else bg)
            idx = x * 3
            row[idx : idx + 3] = bytes(col)
        rows.append(bytes(row))
    return _encode_png(size, size, rows)


def _render_favicon_ico() -> bytes:
    """Wrap a 32x32 PNG icon inside a valid single-entry ICO container."""
    png = _render_icon_png(32)
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", 32, 32, 0, 0, 1, 32, len(png), 6 + 16)
    return header + entry + png


def _render_og_image_png() -> bytes:
    """Render a crisp 1200x630 FNX Labs Open Graph card in pure stdlib Python."""
    w, h = 1200, 630
    bg = bytes((11, 16, 32))
    card = bytes((18, 26, 47))
    border = bytes((37, 52, 87))
    accent = bytes((96, 165, 250))
    ok = bytes((74, 222, 128))
    violet = bytes((196, 181, 253))
    text_col = bytes((230, 237, 247))
    muted_col = bytes((147, 164, 195))

    # Minimal 5x7 uppercase bitmap font for clean crisp title & subtitle
    FONT: dict[str, list[str]] = {
        "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
        "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
        "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
        "D": ["11100", "10010", "10001", "10001", "10001", "10010", "11100"],
        "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
        "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
        "G": ["01110", "10001", "10000", "10111", "10001", "10001", "01110"],
        "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
        "I": ["01110", "00100", "00100", "00100", "00100", "00100", "01110"],
        "J": ["00111", "00010", "00010", "00010", "10010", "10010", "01100"],
        "K": ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
        "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
        "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
        "N": ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
        "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
        "P": ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
        "Q": ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
        "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
        "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
        "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
        "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
        "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
        "W": ["10001", "10001", "10001", "10101", "10101", "11011", "10001"],
        "X": ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
        "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
        "Z": ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
        "0": ["01110", "10011", "10101", "10101", "11001", "10001", "01110"],
        "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
        "2": ["01110", "10001", "00001", "00110", "01000", "10000", "11111"],
        "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
        "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
        "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
        "6": ["01110", "10000", "11110", "10001", "10001", "10001", "01110"],
        "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
        "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
        "9": ["01110", "10001", "10001", "01111", "00001", "00001", "01110"],
        ".": ["00000", "00000", "00000", "00000", "00000", "01100", "01100"],
        "+": ["00000", "00100", "00100", "11111", "00100", "00100", "00000"],
        "-": ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
        " ": ["00000"] * 7,
    }

    canvas = [bytearray(bg * w) for _ in range(h)]

    def fill_rect(x0: int, y0: int, x1: int, y1: int, col: bytes) -> None:
        span = col * max(0, x1 - x0)
        for yy in range(max(0, y0), min(h, y1)):
            canvas[yy][x0 * 3 : x1 * 3] = span

    def draw_text(txt: str, x: int, y: int, scale: int, col: bytes) -> None:
        cx = x
        for ch in txt.upper():
            glyph = FONT.get(ch, FONT[" "])
            for gy, row_bits in enumerate(glyph):
                for gx, bit in enumerate(row_bits):
                    if bit == "1":
                        fill_rect(cx + gx * scale, y + gy * scale, cx + (gx + 1) * scale, y + (gy + 1) * scale, col)
            cx += 6 * scale

    # Outer card & subtle accent top bar
    fill_rect(48, 48, w - 48, h - 48, border)
    fill_rect(51, 51, w - 51, h - 51, card)
    fill_rect(51, 51, w - 51, 59, accent)

    # FNX square emblem
    fill_rect(96, 108, 186, 198, bg)
    fill_rect(120, 130, 135, 184, accent)
    fill_rect(120, 130, 165, 143, accent)
    fill_rect(120, 152, 160, 165, accent)

    draw_text("FNX LABS", 216, 118, 7, text_col)
    draw_text("CONTAINER IMAGE CATALOG", 216, 186, 4, accent)
    draw_text("HARDENED DEBIAN 13 - DAILY REBUILDS", 96, 286, 4, text_col)
    draw_text("0 FIXABLE CVES - COSIGN OIDC - SLSA L3 - SBOM", 96, 354, 3, ok)
    draw_text("DOCKER HUB + GHCR + GITLAB CONTAINER REGISTRY", 96, 412, 3, violet)
    draw_text("CATALOG.FNXLABS.NET.AR", 96, 502, 4, muted_col)

    return _encode_png(w, h, [bytes(r) for r in canvas])


def render_404_html() -> str:
    css_ver = _asset_ver(NOT_FOUND_CSS)
    init_ver = _asset_ver(THEME_INIT_JS)
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "  <meta charset=\"utf-8\">\n"
        f"  <meta http-equiv=\"Content-Security-Policy\" content=\"{CATALOG_META_CSP}\">\n"
        "  <meta name=\"referrer\" content=\"strict-origin-when-cross-origin\">\n"
        "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "  <meta name=\"color-scheme\" content=\"dark light\">\n"
        "  <meta name=\"theme-color\" content=\"#0b1020\" media=\"(prefers-color-scheme: dark)\">\n"
        "  <meta name=\"theme-color\" content=\"#f6f8fc\" media=\"(prefers-color-scheme: light)\">\n"
        "  <title>404 - FNX Labs Container Image Catalog</title>\n"
        "  <link rel=\"icon\" href=\"/favicon.ico\" sizes=\"32x32\">\n"
        "  <link rel=\"icon\" href=\"/favicon.svg\" type=\"image/svg+xml\">\n"
        f"  <script src=\"/theme-init.js?v={init_ver}\"></script>\n"
        f"  <link rel=\"stylesheet\" href=\"/404.css?v={css_ver}\">\n"
        "</head>\n<body>\n"
        "  <main class=\"card\">\n"
        "    <h1>Page not found</h1>\n"
        "    <p>The requested catalog path does not exist. Return to the FNX Labs Container Image Catalog maintained by Daniel G. Cosenza from FNX Labs.</p>\n"
        "    <a href=\"/\">Back to Container Catalog</a>\n"
        "  </main>\n"
        "</body>\n</html>\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build FNX Labs container catalog site.")
    parser.add_argument("--owner", default="dgcosenza")
    parser.add_argument("--out", default="site")
    parser.add_argument("--min-repos", type=int, default=0)
    parser.add_argument("--allow-shrink", action="store_true")
    args = parser.parse_args()

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    PREVIOUS.update(load_previous_catalog())
    GITLAB_REPO_URLS.update(load_gitlab_repo_urls(args.owner))
    dh_stats, dh_total_stars, dh_total_pulls = load_dockerhub_stats(args.owner)
    DOCKERHUB_STATS.clear()
    DOCKERHUB_STATS.update(dh_stats)
    gitlab_stars_live = load_gitlab_project_stars(args.owner)
    try:
        repos = list_docker_repos(args.owner, token)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if not repos:
        print("ERROR: no public *-docker repositories found.", file=sys.stderr)
        return 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(fetch_repo_record, args.owner, r, token) for r in repos]
        images = [f.result() for f in futs]
    images.sort(key=lambda x: x["name"])

    guard_errors = validate_catalog_completeness(
        images,
        previous=PREVIOUS,
        min_repos=args.min_repos,
        allow_shrink=args.allow_shrink,
    )
    if guard_errors:
        for err in guard_errors:
            print(f"ERROR: atomic catalog guard rejected build: {err}", file=sys.stderr)
        return 1

    gh_stars_total = (
        GITHUB_ACCOUNT_STARS
        if GITHUB_ACCOUNT_STARS is not None
        else sum(int(i.get("github_stars") or 0) for i in images)
    )
    dh_stars_total = (
        dh_total_stars
        if dh_total_stars is not None
        else int(PREVIOUS_SUMMARY.get("dockerhub_stars") or sum(int(i.get("dockerhub_stars") or 0) for i in images))
    )
    dh_pulls_total = (
        dh_total_pulls
        if dh_total_pulls is not None
        else int(PREVIOUS_SUMMARY.get("dockerhub_pulls") or sum(int(i.get("dockerhub_pulls") or 0) for i in images))
    )
    gl_stars_total = (
        gitlab_stars_live
        if gitlab_stars_live is not None
        else int(PREVIOUS_SUMMARY.get("gitlab_stars") or 0)
    )
    ghcr_pulls_sum = sum(int(i.get("ghcr_pulls") or 0) for i in images)
    ghcr_pulls_total = (
        ghcr_pulls_sum
        if ghcr_pulls_sum > 0
        else int(PREVIOUS_SUMMARY.get("ghcr_pulls") or 0)
    )

    summary = {
        "total_images": len(images),
        "total_hub_images": sum(len(i.get("hub_images") or [i["name"]]) for i in images),
        "passing_ci": sum(1 for i in images if i["ci_status"] == "success"),
        "zero_fixable_cves": sum(1 for i in images if i["fixable_critical_high"] == 0),
        "signed_images": sum(1 for i in images if i["signed"]),
        "slsa_images": sum(1 for i in images if i["slsa_provenance"]),
        "multi_arch_images": sum(1 for i in images if len(i["architectures"]) >= 2),
        "best_practices_passing": sum(
            1 for i in images if i["bestpractices_level"] in ("passing", "silver", "gold")
        ),
        "rootless_images": sum(1 for i in images if i.get("runtime_mode") == "rootless"),
        "drops_privileges_images": sum(1 for i in images if i.get("runtime_mode") == "drops-privileges"),
        "root_images": sum(1 for i in images if i.get("runtime_mode") == "root"),
        "rebuilds_running": sum(1 for i in images if i["ci_rebuild_running"]),
        "github_stars": gh_stars_total,
        "dockerhub_stars": dh_stars_total,
        "gitlab_stars": gl_stars_total,
        "total_stars": gh_stars_total + dh_stars_total + gl_stars_total,
        "dockerhub_pulls": dh_pulls_total,
        "ghcr_pulls": ghcr_pulls_total,
        "total_pulls": dh_pulls_total + ghcr_pulls_total,
    }

    retention_policy = load_retention_policy()
    catalog = {
        "schema_version": 2,
        "maintainer": "Daniel G. Cosenza from FNX Labs",
        "owner": args.owner,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "retention_policy": retention_policy,
        "summary": summary,
        "images": images,
    }

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(out_dir / ".nojekyll", "")
    _atomic_write_text(out_dir / "catalog.json", json.dumps(catalog, indent=2) + "\n")
    _atomic_write_text(out_dir / "retention-policy.json", json.dumps(retention_policy, indent=2) + "\n")
    write_badges(out_dir, catalog)
    write_static_assets(out_dir)
    page_html = "\n".join(line.rstrip() for line in render_html(catalog).splitlines()) + "\n"
    _atomic_write_text(out_dir / "index.html", page_html)
    _atomic_write_text(out_dir / "404.html", render_404_html())
    base_url = "https://catalog.fnxlabs.net.ar/"
    (out_dir / "favicon.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Catalog icon">'
        '<rect width="64" height="64" rx="12" fill="#0b1020"/>'
        '<path d="M18 16h30v9H28v8h17v9H28v14h-10z" fill="#60a5fa"/>'
        "</svg>\n",
        encoding="utf-8",
    )
    (out_dir / "favicon.ico").write_bytes(_render_favicon_ico())
    (out_dir / "apple-touch-icon.png").write_bytes(_render_icon_png(180))
    (out_dir / "og-image.png").write_bytes(_render_og_image_png())

    well_known = out_dir / ".well-known"
    well_known.mkdir(parents=True, exist_ok=True)
    sec_expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365)).strftime(
        "%Y-%m-%dT00:00:00.000Z"
    )
    (well_known / "security.txt").write_text(
        f"Contact: https://github.com/{args.owner}/{args.owner}.github.io/security/advisories/new\n"
        f"Policy: https://github.com/{args.owner}/{args.owner}.github.io/blob/main/SECURITY.md\n"
        f"Canonical: {base_url}.well-known/security.txt\n"
        "Preferred-Languages: en, es\n"
        f"Expires: {sec_expires}\n",
        encoding="utf-8",
    )
    (out_dir / "robots.txt").write_text(
        "User-agent: *\n"
        "Allow: /\n\n"
        "# AI training and AI crawlers: no access\n"
        "User-agent: GPTBot\n"
        "User-agent: ClaudeBot\n"
        "User-agent: anthropic-ai\n"
        "User-agent: Google-Extended\n"
        "User-agent: Applebot-Extended\n"
        "User-agent: CCBot\n"
        "User-agent: PerplexityBot\n"
        "User-agent: Bytespider\n"
        "User-agent: Amazonbot\n"
        "User-agent: meta-externalagent\n"
        "User-agent: cohere-ai\n"
        "User-agent: Diffbot\n"
        "User-agent: omgili\n"
        "Disallow: /\n\n"
        f"Sitemap: {base_url}sitemap.xml\n",
        encoding="utf-8",
    )
    lastmod = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    (out_dir / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"  <url><loc>{base_url}</loc><lastmod>{lastmod}</lastmod></url>\n"
        "</urlset>\n",
        encoding="utf-8",
    )

    print(
        f"Built catalog in {out_dir}: {summary['total_images']} images, "
        f"{summary['passing_ci']} passing CI, {summary['zero_fixable_cves']} zero fixable CVEs, "
        f"{summary['signed_images']} signed, {summary['multi_arch_images']} multi-arch."
    )
    return 0


def write_badges(out_dir: pathlib.Path, catalog: dict) -> None:
    """Emit Shields.io endpoint JSON badges for the catalog and every published image."""
    badges_root = out_dir / "badges"
    cat_dir = badges_root / "catalog"
    cat_dir.mkdir(parents=True, exist_ok=True)

    summary = catalog.get("summary") or {}
    total = int(summary.get("total_images") or 0)
    total_hub = int(summary.get("total_hub_images") or total)
    passing = int(summary.get("passing_ci") or 0)
    clean_cves = int(summary.get("zero_fixable_cves") or 0)
    signed = int(summary.get("signed_images") or 0)
    slsa = int(summary.get("slsa_images") or 0)
    bp_passing = int(summary.get("best_practices_passing") or 0)
    rootless_cnt = int(summary.get("rootless_images") or 0)
    drops_cnt = int(summary.get("drops_privileges_images") or 0)

    def _emit(path: pathlib.Path, label: str, message: str, color: str) -> None:
        payload = {
            "schemaVersion": 1,
            "label": label,
            "message": message,
            "color": color,
        }
        path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")

    all_ok = total > 0 and passing == total and clean_cves == total
    _emit(
        cat_dir / "summary.json",
        "FNX Labs Catalog",
        f"{total} repos ({total_hub} images) · {clean_cves}/{total} clean",
        "brightgreen" if all_ok else "yellow",
    )
    _emit(
        cat_dir / "ci.json",
        "catalog CI",
        f"{passing}/{total} passing",
        "brightgreen" if total > 0 and passing == total else "red",
    )
    _emit(
        cat_dir / "cves.json",
        "Trivy + Grype",
        f"{clean_cves}/{total} zero fixable CVEs",
        "brightgreen" if total > 0 and clean_cves == total else "red",
    )
    _emit(
        cat_dir / "supply-chain.json",
        "supply chain",
        f"{min(signed, slsa)}/{total} Cosign + SLSA L3",
        "blueviolet" if total > 0 and signed == total and slsa == total else "yellow",
    )
    _emit(
        cat_dir / "best-practices.json",
        "OpenSSF Best Practices",
        f"{bp_passing}/{total} passing",
        "brightgreen" if total > 0 and bp_passing == total else "yellowgreen",
    )
    non_root_cnt = rootless_cnt + drops_cnt
    _emit(
        cat_dir / "rootless.json",
        "rootless",
        f"{non_root_cnt}/{total} non-root ({rootless_cnt} native)",
        "brightgreen" if total > 0 and (non_root_cnt * 10 >= total * 8) else "yellowgreen",
    )
    _emit(
        cat_dir / "retention.json",
        "retention policy",
        "30d snapshots · latest forever",
        "0A7BBB",
    )
    gh_stars = int(summary.get("github_stars") or 0)
    dh_stars = int(summary.get("dockerhub_stars") or 0)
    gl_stars = int(summary.get("gitlab_stars") or 0)
    total_stars = int(summary.get("total_stars") or (gh_stars + dh_stars + gl_stars))
    dh_pulls = int(summary.get("dockerhub_pulls") or 0)
    ghcr_pulls = int(summary.get("ghcr_pulls") or 0)
    total_pulls = int(summary.get("total_pulls") or (dh_pulls + ghcr_pulls))
    _emit(
        cat_dir / "stars.json",
        "stars",
        f"{total_stars} (GH {gh_stars} · Hub {dh_stars} · GL {gl_stars})",
        "eab308" if total_stars > 0 else "64748b",
    )
    _emit(cat_dir / "github-stars.json", "GitHub stars", str(gh_stars), "181717")
    _emit(cat_dir / "dockerhub-stars.json", "Docker Hub stars", str(dh_stars), "2496ED")
    _emit(cat_dir / "gitlab-stars.json", "GitLab stars", str(gl_stars), "FC6D26")
    _emit(
        cat_dir / "dockerhub-pulls.json",
        "Docker Hub pulls",
        format_compact_count(dh_pulls),
        "2496ED",
    )
    _emit(
        cat_dir / "ghcr-pulls.json",
        "GHCR pulls",
        format_compact_count(ghcr_pulls),
        "181717",
    )
    _emit(
        cat_dir / "pulls.json",
        "total pulls",
        f"{format_compact_count(total_pulls)} (Hub {format_compact_count(dh_pulls)} · GHCR {format_compact_count(ghcr_pulls)})",
        "0A7BBB",
    )

    for img in catalog.get("images") or []:
        name = str(img.get("name") or "").strip()
        if not name or "/" in name or ".." in name:
            continue
        idir = badges_root / name
        idir.mkdir(parents=True, exist_ok=True)

        ci_status = img.get("ci_status") or "failure"
        bdate = img.get("build_date") or ""
        ci_msg = f"passing ({bdate})" if ci_status == "success" and bdate else ("passing" if ci_status == "success" else "failing")
        _emit(idir / "ci.json", "daily CI", ci_msg, "brightgreen" if ci_status == "success" else "red")

        fix = img.get("fixable_critical_high")
        if fix == 0:
            _emit(idir / "cves.json", "Trivy + Grype", "0 fixable CVEs", "brightgreen")
        elif isinstance(fix, int):
            _emit(idir / "cves.json", "Trivy + Grype", f"{fix} fixable", "red")
        else:
            _emit(idir / "cves.json", "Trivy + Grype", "check required", "yellow")

        sc_parts = []
        if img.get("signed"):
            sc_parts.append("Cosign")
        if img.get("slsa_provenance"):
            sc_parts.append("SLSA L3")
        if img.get("sbom"):
            sc_parts.append("SBOM")
        _emit(
            idir / "supply-chain.json",
            "supply chain",
            " + ".join(sc_parts) if sc_parts else "unsigned",
            "blueviolet" if len(sc_parts) == 3 else "yellow",
        )

        arches = [str(a).removeprefix("linux/") for a in (img.get("architectures") or [])]
        _emit(idir / "arch.json", "arch", " | ".join(arches) or "amd64", "007ec6")

        base_os = str(img.get("base_os") or "Debian 13")
        _emit(idir / "base.json", "base", base_os, "A81D33")

        score = img.get("scorecard_score")
        if isinstance(score, (int, float)):
            s_color = "brightgreen" if score >= 8.0 else ("yellowgreen" if score >= 7.0 else "yellow")
            _emit(idir / "scorecard.json", "OpenSSF Scorecard", f"{score:.1f} / 10", s_color)

        rt_mode = str(img.get("runtime_mode") or "root")
        rt_user = short_runtime_user(str(img.get("runtime_user") or ""))
        if rt_mode == "rootless":
            _emit(
                idir / "rootless.json",
                "rootless",
                f"yes ({rt_user})" if rt_user else "yes",
                "brightgreen",
            )
        elif rt_mode == "drops-privileges":
            _emit(idir / "rootless.json", "rootless", "drops privileges", "007ec6")
        else:
            _emit(idir / "rootless.json", "rootless", "no (root)", "fe7d37")

        img_stars = int(img.get("github_stars") or 0) + int(img.get("dockerhub_stars") or 0)
        _emit(
            idir / "stars.json",
            "stars",
            str(img_stars),
            "eab308" if img_stars > 0 else "64748b",
        )
        img_dh_pulls = int(img.get("dockerhub_pulls") or 0)
        img_ghcr_pulls = int(img.get("ghcr_pulls") or 0)
        img_total_pulls = int(img.get("total_pulls") or (img_dh_pulls + img_ghcr_pulls))
        _emit(
            idir / "ghcr-pulls.json",
            "GHCR pulls",
            format_compact_count(img_ghcr_pulls),
            "181717",
        )
        _emit(
            idir / "pulls.json",
            "pulls",
            format_compact_count(img_total_pulls),
            "0A7BBB",
        )


if __name__ == "__main__":
    raise SystemExit(main())
