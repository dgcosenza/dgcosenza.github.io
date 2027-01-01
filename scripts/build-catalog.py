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
IMAGE_METADATA_PATH = pathlib.Path(__file__).resolve().parents[1] / "image-catalog-metadata.json"
IMAGE_METADATA: dict[str, Any] = {}


def load_image_metadata() -> dict[str, Any]:
    if IMAGE_METADATA_PATH.is_file():
        try:
            data = json.loads(IMAGE_METADATA_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"categories": {}, "images": {}}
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

    meta_root = IMAGE_METADATA or load_image_metadata()
    meta_cats = _as_mapping(meta_root.get("categories"))
    meta_entry = _as_mapping(_as_mapping(meta_root.get("images")).get(slug))
    cat_slug = sanitize_text(meta_entry.get("category"))
    cat_info = _as_mapping(meta_cats.get(cat_slug))
    cat_en = sanitize_text(cat_info.get("en"))
    cat_es = sanitize_text(cat_info.get("es"))
    purpose_en = sanitize_text(meta_entry.get("purpose_en")) or sanitize_text(repo.get("description"))
    purpose_es = sanitize_text(meta_entry.get("purpose_es")) or purpose_en
    raw_comps = _as_mapping(meta_entry.get("components"))
    components: dict[str, dict[str, str]] = {}
    if raw_comps:
        for h in hub_images:
            cdata = _as_mapping(raw_comps.get(h))
            if cdata:
                components[h] = {
                    "purpose_en": sanitize_text(cdata.get("purpose_en")),
                    "purpose_es": sanitize_text(cdata.get("purpose_es")),
                }

    return {
        "name": slug,
        "repo_name": name,
        "repo_url": repo["html_url"],
        "description": sanitize_text(repo.get("description")),
        "category": cat_slug,
        "category_en": cat_en,
        "category_es": cat_es,
        "purpose_en": purpose_en,
        "purpose_es": purpose_es,
        "components": components,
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
:root{color-scheme:dark;--bg:#0b1020;--surface:#121a2f;--surface-2:#18233f;--border:#253457;--text:#e6edf7;--desc-fg:#cbd5e1;--muted:#93a4c3;--accent:#60a5fa;--ok-bg:rgba(34,197,94,.14);--ok-fg:#4ade80;--warn-bg:rgba(250,204,21,.14);--warn-fg:#facc15;--fail-bg:rgba(248,113,113,.16);--fail-fg:#f87171;--info-bg:rgba(96,165,250,.14);--info-fg:#93c5fd;--acc-bg:rgba(167,139,250,.16);--acc-fg:#c4b5fd;--muted-bg:rgba(148,163,184,.14)}
@media (prefers-color-scheme:light){:root:not([data-theme="dark"]){color-scheme:light;--bg:#f6f8fc;--surface:#fff;--surface-2:#f1f5fb;--border:#d9e2ef;--text:#0f172a;--desc-fg:#334155;--muted:#475569;--accent:#1d4ed8;--ok-bg:#dcfce7;--ok-fg:#166534;--warn-bg:#fef9c3;--warn-fg:#854d0e;--fail-bg:#fee2e2;--fail-fg:#991b1b;--info-bg:#dbeafe;--info-fg:#1e40af;--acc-bg:#ede9fe;--acc-fg:#5b21b6;--muted-bg:#e2e8f0}}
:root[data-theme="light"]{color-scheme:light;--bg:#f6f8fc;--surface:#fff;--surface-2:#f1f5fb;--border:#d9e2ef;--text:#0f172a;--desc-fg:#334155;--muted:#475569;--accent:#1d4ed8;--ok-bg:#dcfce7;--ok-fg:#166534;--warn-bg:#fef9c3;--warn-fg:#854d0e;--fail-bg:#fee2e2;--fail-fg:#991b1b;--info-bg:#dbeafe;--info-fg:#1e40af;--acc-bg:#ede9fe;--acc-fg:#5b21b6;--muted-bg:#e2e8f0}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Inter,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,summary:focus-visible,.table-card:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.skip-link{position:absolute;left:-9999px;top:0;background:#1d4ed8;color:#fff;padding:.5rem .9rem;border-radius:0 0 8px 0;font-weight:600;z-index:100}
.skip-link:focus{left:0}
.wrap{max-width:1380px;margin:0 auto;padding:2rem 1.25rem 3rem}
header{margin-bottom:1.75rem}
.header-bar{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin-bottom:1rem}
.eco-nav{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem;flex:1 1 auto;min-width:0}
.header-controls{display:inline-flex;flex-wrap:wrap;align-items:center;gap:.5rem;margin-left:auto;flex-shrink:0;max-width:100%}
.lang-switcher{display:inline-flex;align-items:center;gap:2px;padding:2px 4px 2px 8px;border-radius:999px;border:1px solid var(--border);background:var(--surface);flex-shrink:0}
.lang-icon{color:var(--accent);flex-shrink:0;margin-right:2px}
.lang-btn{appearance:none;border:0;background:transparent;color:var(--text);font-family:inherit;font-size:.76rem;font-weight:700;letter-spacing:.05em;line-height:1;min-width:28px;min-height:28px;padding:0 .42rem;border-radius:999px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;transition:background-color .15s ease,color .15s ease}
.lang-btn:hover{background:var(--surface-2);color:var(--text)}
.lang-btn.is-active{background:#1d4ed8;color:#fff}
.lang-sep{color:var(--muted);font-size:.76rem;user-select:none}
.eco-link{display:inline-flex;align-items:center;padding:.35rem .75rem;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.82rem;font-weight:600;line-height:1.25;text-decoration:none;transition:border-color .15s ease,background-color .15s ease}
.eco-link:hover{border-color:var(--accent);background:var(--surface-2);color:var(--text);text-decoration:none}
.eco-link.eco-cta{border-color:var(--accent);background:var(--info-bg);color:var(--text)}
.eco-link.eco-cta:hover{border-color:var(--accent);background:var(--surface-2);color:var(--text)}
.eco-theme-btn{cursor:pointer;font-family:inherit;min-height:34px}
h1{margin:0 0 .4rem;font-size:1.85rem;letter-spacing:-.02em}
.lead{margin:0;color:var(--muted);max-width:none;text-wrap:pretty}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:.85rem;margin:1.5rem 0}
.kpi{min-width:0;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:.95rem 1.1rem}
.kpi-num{font-size:1.6rem;font-weight:700;letter-spacing:-.02em;white-space:nowrap}
.kpi-lbl{font-size:.82rem;color:var(--muted);margin-top:.15rem;text-wrap:balance}
.toolbar{display:flex;flex-wrap:wrap;gap:.65rem;align-items:center;margin-bottom:1rem}
.search{flex:1 1 240px;padding:.55rem .85rem;border-radius:8px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.95rem}
.cat-select{flex:0 1 220px;min-height:38px;padding:.45rem .75rem;border-radius:8px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-family:inherit;font-size:.86rem;cursor:pointer}
.chip{padding:.45rem .8rem;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--text);font-size:.84rem;cursor:pointer}
.chip.active{background:#1d4ed8;border-color:#1d4ed8;color:#fff}
.table-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow-x:auto;contain:layout style}
table{width:100%;border-collapse:collapse;font-size:.85rem}
th,td{padding:.65rem .42rem;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:var(--surface-2);white-space:nowrap}
tr:last-child td{border-bottom:none}
.img-row:nth-of-type(n+8){content-visibility:auto;contain-intrinsic-size:auto 112px}
.img-title{display:flex;flex-wrap:wrap;align-items:center;gap:.38rem .5rem;font-weight:600;font-size:.98rem}
.cat-pill{background:var(--surface-2);color:var(--muted);border:1px solid var(--border);font-weight:500}
.desc{color:var(--desc-fg);font-size:.82rem;line-height:1.45;margin-top:.26rem;max-width:48ch;text-wrap:pretty}
.comp-details{margin-top:.32rem;max-width:48ch;font-size:.77rem;color:var(--muted)}
.comp-details summary{cursor:pointer;color:var(--accent);font-weight:600;list-style-position:outside;padding:.1rem 0}
.comp-details summary:hover{text-decoration:underline}
.comp-list{margin:.3rem 0 .1rem;padding-left:1.1rem;color:var(--desc-fg);line-height:1.42}
.comp-list li{margin-bottom:.22rem}
.comp-list li:last-child{margin-bottom:0}
.comp-list code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.76rem;color:var(--text);background:var(--surface-2);border:1px solid var(--border);border-radius:4px;padding:.02rem .28rem;white-space:nowrap}
.links{font-size:.78rem;color:var(--muted);margin-top:.28rem;max-width:48ch}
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
.empty-row td{text-align:center;color:var(--muted);padding:1.5rem 1rem;font-size:.9rem}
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
@media (max-width:720px){.wrap{padding:1.25rem .85rem 2.25rem}.header-controls{margin-left:0}.lang-btn{min-width:34px;min-height:34px}.eco-link{min-height:36px}.eco-theme-btn{margin-left:0}h1{font-size:1.5rem}.kpis{grid-template-columns:repeat(2,minmax(0,1fr));gap:.65rem}.kpi:last-child:nth-child(odd){grid-column:1/-1}.search,.cat-select{flex:1 1 100%}.chip{min-height:36px}.result-count{width:100%;margin-left:0}.policy-card,.commercial-card{padding:1rem}.policy-grid,.commercial-grid,.pay-bar{grid-template-columns:1fr}.pay-block+.pay-block{border-left:none;border-top:1px solid var(--border);padding-left:0;padding-top:.85rem}.btn-cta,.btn-cta-secondary{min-height:42px}.pay-cta{width:100%}.pay-addr-row{flex-wrap:wrap}.pay-addr{flex:1 1 100%}.btn-copy-addr{min-height:38px}}
@media (pointer:coarse){.lang-btn{min-width:36px;min-height:36px}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
""".strip()

NOT_FOUND_CSS = (
    ":root{color-scheme:dark;--bg:#0b1020;--surface:#121a2f;--surface-2:#18233f;--border:#253457;--text:#e6edf7;--muted:#93a4c3;--accent:#60a5fa}"
    "@media (prefers-color-scheme:light){:root:not([data-theme=\"dark\"]){color-scheme:light;--bg:#f6f8fc;--surface:#fff;--surface-2:#f1f5fb;--border:#d9e2ef;--text:#0f172a;--muted:#475569;--accent:#1d4ed8}}"
    ":root[data-theme=\"light\"]{color-scheme:light;--bg:#f6f8fc;--surface:#fff;--surface-2:#f1f5fb;--border:#d9e2ef;--text:#0f172a;--muted:#475569;--accent:#1d4ed8}"
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;"
    "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Inter,sans-serif;background:var(--bg);color:var(--text)}"
    ".card{max-width:480px;width:100%;background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:2rem;text-align:center}"
    ".card-top{display:flex;justify-content:center;margin-bottom:1.1rem}"
    ".lang-switcher{display:inline-flex;align-items:center;gap:2px;padding:2px 4px 2px 8px;border-radius:999px;border:1px solid var(--border);background:var(--surface-2)}"
    ".lang-icon{color:var(--accent);flex-shrink:0;margin-right:2px}"
    ".lang-btn{appearance:none;border:0;background:transparent;color:var(--text);font-family:inherit;font-size:.76rem;font-weight:700;letter-spacing:.05em;line-height:1;min-width:28px;min-height:28px;padding:0 .42rem;border-radius:999px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;transition:background-color .15s ease,color .15s ease}"
    ".lang-btn:hover{background:var(--surface);color:var(--text)}"
    ".lang-btn.is-active{background:#1d4ed8;color:#fff}"
    ".lang-sep{color:var(--muted);font-size:.76rem;user-select:none}"
    "h1{margin:0 0 .5rem;font-size:1.6rem}p{color:var(--muted);margin:0 0 1.25rem;line-height:1.5}"
    "a{display:inline-block;padding:.55rem 1rem;border-radius:8px;background:#1d4ed8;color:#fff;text-decoration:none;font-weight:600}"
    "a:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}"
)

THEME_INIT_JS = (
    '(function(){const k="fnx-theme",r=document.documentElement;'
    'function c(){try{const p=document.cookie?document.cookie.split(";"):[];'
    'for(let i=0;i<p.length;i++){const s=p[i].trim();if(s.indexOf(k+"=")===0){'
    'const v=decodeURIComponent(s.slice(k.length+1));if(v==="light"||v==="dark")return v}}'
    '}catch(_e){}return null}'
    'let t=c();if(!t){try{const l=localStorage.getItem(k);if(l==="light"||l==="dark")t=l}catch(_e){}}'
    'if(t)r.dataset.theme=t;'
    'try{const u=(new URLSearchParams(location.search).get("lang")||"").toLowerCase(),'
    'sl=(localStorage.getItem("fnx_lang")||"").toLowerCase(),'
    'lg=(u==="es"||u==="en")?u:(sl==="es"||sl==="en")?sl:"";'
    'if(lg)r.lang=lg}catch(_e){}})();'
)

CATALOG_I18N: dict[str, dict[str, str]] = {
    "en": {
        "pageTitle": "FNX Labs Container Image Catalog - Daniel G. Cosenza",
        "metaDesc": "Hardened, daily-rebuilt Debian 13 container images with Cosign OIDC signatures, SLSA Build L3 provenance, SBOMs, and zero fixable CVEs of any severity.",
        "ogImageAlt": "FNX Labs Container Image Catalog - Hardened Debian 13 Container Images",
        "ogLocale": "en_US",
        "err404PageTitle": "404 - FNX Labs Container Image Catalog",
        "err404Heading": "Page not found",
        "err404Body": "The requested catalog path does not exist. Return to the FNX Labs Container Image Catalog maintained by Daniel G. Cosenza from FNX Labs.",
        "err404Back": "Back to Container Catalog",
        "skipToCatalog": "Skip to catalog",
        "ecoNavAria": "FNX Labs Ecosystem",
        "langNavAria": "Language selector",
        "navBlog": "Engineering Blog",
        "navGitlab": "GitLab Registry",
        "navRetention": "Retention Policy",
        "navCommercial": "Commercial SLA & Mirrors",
        "navKofi": "Support on Ko-fi",
        "navConsulting": "Custom Images & Consulting",
        "themeDark": "Dark",
        "themeLight": "Light",
        "themeToDarkAria": "Switch to dark theme",
        "themeToLightAria": "Switch to light theme",
        "heroTitle": "FNX Labs Container Image Catalog",
        "leadP1": "Hardened, daily-rebuilt Debian 13 (",
        "leadP2": ") container images maintained by ",
        "leadMaintainer": "Daniel G. Cosenza from FNX Labs",
        "leadP3": ". Every published digest is gated on ",
        "leadCveGate": "0 fixable CVEs of any severity",
        "leadP4": " (Trivy + Grype on SBOM), efficiency-checked with Dive, keyless-signed with ",
        "leadP5": ", attested with ",
        "leadSboms": "SPDX & CycloneDX SBOMs",
        "leadP6": " and ",
        "leadP7": " provenance, and mirrored with identical multi-arch digests to ",
        "leadAnd": ", and ",
        "leadImpact": "Impact & Metrics",
        "kpiSectionAria": "Catalog summary",
        "kpiRepos": "Repositories ({0} Container Images)",
        "kpiPassingCi": "Passing Daily CI",
        "kpiZeroCve": "Zero Fixable CVEs (All Severities)",
        "kpiSigned": "Cosign OIDC Signed",
        "kpiMultiArch": "Multi-Arch (amd64 + arm64)",
        "kpiBestPractices": "OpenSSF Best Practices Passing",
        "kpiRootless": "Native Rootless (+{0} drop privs)",
        "kpiPulls": "Pulls (Hub {0} \u00b7 GHCR {1})",
        "kpiStars": "\u2605 {0} Stars (GH {1} \u00b7 Hub {2} \u00b7 GL {3})",
        "searchPlaceholder": "Filter by name, purpose, or keyword",
        "searchTitle": "Press / to focus",
        "searchAria": "Filter images",
        "catFilterAria": "Filter by category",
        "catAll": "All categories",
        "cat_web-proxy": "Web & Reverse Proxy",
        "cat_databases": "Databases & Caches",
        "cat_networking": "Networking, DNS & VPN",
        "cat_monitoring": "Observability & Alerts",
        "cat_devops": "DevOps, Git & Tooling",
        "cat_cloud-files": "Cloud, Docs & Files",
        "cat_media-home": "Media & Smart Home",
        "cat_desktop-vm": "Web Desktops, Remote & VMs",
        "cat_gaming-retro": "Gaming & Retro",
        "compSummary": "Includes {0} images (view what each does)",
        "tableRegionAria": "Container image catalog table",
        "chipAll": "All",
        "chipPassing": "Passing CI",
        "chipSigned": "Signed",
        "chipMulti": "Multi-Arch",
        "chipZero": "0 Fixable CVEs",
        "chipRootless": "Rootless",
        "chipOss": "Pure OSS",
        "resultCount": "Showing {0} of {1} repositories",
        "emptyState": "No repositories match the current search or filter.",
        "thImage": "Image",
        "thVersion": "Version / Base",
        "thArch": "Architectures",
        "thCi": "Daily CI",
        "thCve": "CVE Gate",
        "thSupply": "Supply Chain",
        "thOpenssf": "OpenSSF",
        "thLicenses": "Licenses",
        "btnVerify": "Verify",
        "btnCopy": "Copy",
        "btnCopied": "Copied",
        "rowReleases": "Releases",
        "rowBuilt": "Built {0}",
        "rowStarsAria": "{0} stars (GitHub {1}, Docker Hub {2})",
        "hubPullsTitle": "Docker Hub: {0} pulls",
        "ghcrPullsTitle": "GHCR: {0} pulls",
        "rtRootlessTitle": "Runs natively as non-root OCI user {0}",
        "rtDropsPrivs": "Drops privs",
        "rtDropsPrivsTitle": "Starts as root for init/bind, drops privileges to non-root",
        "rtRootTitle": "Requires root privileges at runtime",
        "ciPassing": "passing",
        "ciFailing": "failing",
        "ciRebuildRunning": "rebuild running",
        "cveZeroFixable": "0 fixable (all sev)",
        "cveUnfixed": "{0} upstream-unfixed",
        "cveFixable": "{0} fixable",
        "scorecardAria": "OpenSSF Scorecard {0} out of 10",
        "bpPassing": "Best Practices: passing",
        "bpSilver": "Best Practices: silver",
        "bpGold": "Best Practices: gold",
        "bpUnregistered": "Best Practices: unregistered",
        "licPkg": "pkg: {0}",
        "licUp": "up: {0}",
        "licUpWrapper": "up: {0} (wrapper)",
        "licSeeRepo": "up: see repo",
        "detPullLabel": "Pinned pull (Hub \u00b7 GHCR \u00b7 GitLab)",
        "detCosignLabel": "Cosign OIDC verification",
        "detSlsaLabel": "SLSA Build L3 provenance verification",
        "detCopyPullAria": "Copy pull commands for {0}",
        "detCopyCosignAria": "Copy Cosign verification command for {0}",
        "detCopySlsaAria": "Copy SLSA attestation command for {0}",
        "commHeading": "Commercial Support, Immutable Mirrors & Custom Images",
        "commPill": "FNX Labs \u00b7 Commercial SLA & B2B Engineering",
        "commLeadP1": "All {0} public repositories remain ",
        "commLeadStrong1": "MIT-licensed and free to pull forever",
        "commLeadP2": ". For engineering teams requiring multi-year digest immutability, guaranteed CVE response SLAs, or hardened builds for proprietary stacks, ",
        "commLeadP3": " delivers fixed-scope commercial options with zero vendor lock-in.",
        "t1Pill": "Free \u00b7 MIT",
        "t1Title": "Community",
        "t1Unit": "forever",
        "t1Li1Strong": "{0} repos / {1} images",
        "t1Li1Rest": " across Docker Hub, GHCR & GitLab",
        "t1Li2Mid": " & series tags kept forever \u00b7 daily ",
        "t1Li2End": " rebuilds",
        "t1Li3Strong": "30-day rolling",
        "t1Li3Mid": " snapshot retention (",
        "t1Li3Link": "Retention Policy",
        "t1Li4": "Keyless Cosign OIDC, SPDX/CycloneDX SBOM & SLSA L3",
        "t1Cta1": "Browse Public Images",
        "t2Pill": "Solves 30d Pruning",
        "t2Title": "Team Immutable Mirror",
        "t2Unit": "/ month",
        "t2Li1Pre": "Private OCI mirror retaining pinned ",
        "t2Li1Mid": " digests for ",
        "t2Li1Strong": "12\u201324 months",
        "t2Li2Pre": "Directly bridges the 30-day public pruning window documented in ",
        "t2Li3": "Proactive CVE & upstream breaking-change advisories",
        "t2Li4": "Preserves Cosign signatures, SBOMs & SLSA L3 attestations",
        "t2Cta1": "Request Mirror Access",
        "ctaServiceDetails": "Service Details",
        "t3Pill": "Up to 3 Images",
        "t3Title": "Custom Hardened Image SLA",
        "t3Li1Pre": "Dedicated multi-arch (",
        "t3Li1End": ") hardened builds for your stack",
        "t3Li2Strong": "<48h critical CVE rebuild SLA",
        "t3Li2End": " with blocking Trivy + Grype gates",
        "t3Li3": "Audit-ready SPDX/CycloneDX SBOM & SLSA Build L3 bundles",
        "t3Li4": "Private OCI registry delivery & direct maintainer channel",
        "t3Cta1": "Inquire About SLA",
        "t4Pill": "Fixed \u00b7 7\u201310 Days",
        "t4Title": "Supply-Chain Hardening Sprint",
        "t4Unit": "fixed",
        "t4Li1Pre": "Harden up to ",
        "t4Li1Strong": "6 of your own production images",
        "t4Li1End": " in 7\u201310 business days via FNX Labs",
        "t4Li2Pre": "Rootless Debian 13 / ",
        "t4Li2End": " refactor, 0 fixable CVEs & Dive >=95%",
        "t4Li3": "Automated Cosign OIDC, SBOMs, SLSA L3 & SHA-pinned CI workflows",
        "t4Li4": "Complete handoff documentation & OpenSSF Scorecard uplift",
        "t4Cta1": "Book Hardening Sprint",
        "t4Cta2": "View All Sprints",
        "paySponsorTitle": "Sponsor via Ko-fi, Patreon or PayPal.Me",
        "paySponsorPill": "One-time or Monthly",
        "paySponsorDesc": "Support daily hardened image maintenance via Ko-fi (PayPal or card), Patreon, or PayPal.Me. Direct PayPal USD invoicing is also available for commercial SLA tiers & hardening sprints.",
        "payCryptoPill": "BNB Smart Chain (BEP20) only",
        "payCopyAddrAria": "Copy BNB Smart Chain BEP20 address",
        "payCryptoWarnPre": "Send on BNB Smart Chain (BEP20) network only. Need a native BTC or native ADA address? ",
        "payCryptoWarnLink": "Request by email",
        "commNoteStrong": "Direct inquiries & sponsorship:",
        "commNoteMid": " \u00b7 Fixed-scope B2B engineering & SLAs at ",
        "commNoteEnd": " \u00b7 Zero recurring lock-in - all pipelines and Dockerfiles remain in your repositories.",
        "retHeading": "Image Retention & Cleanup Policy",
        "retCadencePill": "Weekly cleanup \u00b7 {0}",
        "retLeadP1": "Because every repository rebuilds daily with ",
        "retLeadP2": " across ",
        "retLeadAnd": ", and ",
        "retLeadP3": ", automated weekly cleanup prunes expired historical snapshots while preserving all active tags, rollback floors, multi-arch child manifests, and Cosign/SBOM/SLSA attestations.",
        "retI1Title": "Floating & series tags",
        "retI1Pill": "Kept forever",
        "retI1Desc": " - never deleted; updated daily after passing all security gates.",
        "retI2Title": "Upstream version tags",
        "retI2Pill": "Current + 2 prior",
        "retI2DescP1": "Version tags (e.g. ",
        "retI2DescP2": ") retain at least the ",
        "retI2DescStrong1": "3 newest versions",
        "retI2DescP3": " per track and minimum ",
        "retI2DescStrong2": "30 days",
        "retI3Title": "Daily dated snapshots",
        "retI3Pill": "30 days \u00b7 min 14",
        "retI3DescP1": "Date-stamped tags (",
        "retI3DescP2": ") are pruned after ",
        "retI3DescStrong1": "30 days",
        "retI3DescP3": ", always keeping at least the ",
        "retI3DescStrong2": "14 most recent",
        "retI3DescP4": " daily builds per track.",
        "retI4Title": "Commit SHA & untagged",
        "retI4Pill": "14 days \u00b7 min 7",
        "retI4DescP1": "Staging tags (",
        "retI4DescP2": ") expire after ",
        "retI4DescStrong1": "14 days",
        "retI4DescP3": " (min 7 kept). Superseded untagged layers & unreferenced referrers expire after ",
        "retI4DescStrong2": "14 days",
        "retI4DescP4": "; live children & signatures are protected.",
        "retNoteStrong1": "Consumer guidance:",
        "retNoteP1": " GitHub Releases (signed checksums, SPDX/CycloneDX SBOMs, and SLSA L3 bundles) are kept ",
        "retNoteStrong2": "indefinitely",
        "retNoteP2": ". If you pin by immutable ",
        "retNoteP3": " digest for more than 30 days without rotating, mirror verified digests to a private registry or use the ",
        "retNoteLink": "Team Immutable Mirror",
        "retNoteP4": " (12\u201324 month digest retention). Full specification: ",
        "footMaintained": "Maintained by ",
        "footFrom": " from ",
        "footServices": "B2B Services",
        "footContact": "Contact",
        "footMit": "Packaging licensed under MIT",
        "footSnapshot": "Snapshot ",
        "footRebuildOne": " ({0} daily rebuild running; status shows the last completed run)",
        "footRebuildMany": " ({0} daily rebuilds running; status shows the last completed run)",
        "footSource": "Source",
        "backToTop": "Back to top",
    },
    "es": {
        "pageTitle": "Cat\u00e1logo de Im\u00e1genes de Contenedores FNX Labs - Daniel G. Cosenza",
        "metaDesc": "Im\u00e1genes de contenedores Debian 13 endurecidas y reconstruidas diariamente con firmas Cosign OIDC, procedencia SLSA Build L3, SBOMs y cero CVEs corregibles de cualquier severidad.",
        "ogImageAlt": "Cat\u00e1logo de Im\u00e1genes de Contenedores FNX Labs - Im\u00e1genes Debian 13 Endurecidas",
        "ogLocale": "es_AR",
        "err404PageTitle": "404 - Cat\u00e1logo de Im\u00e1genes de Contenedores FNX Labs",
        "err404Heading": "P\u00e1gina no encontrada",
        "err404Body": "La ruta solicitada del cat\u00e1logo no existe. Regresa al Cat\u00e1logo de Im\u00e1genes de Contenedores FNX Labs mantenido por Daniel G. Cosenza de FNX Labs.",
        "err404Back": "Volver al Cat\u00e1logo de Contenedores",
        "skipToCatalog": "Ir al cat\u00e1logo",
        "ecoNavAria": "Ecosistema FNX Labs",
        "langNavAria": "Selector de idioma",
        "navBlog": "Blog T\u00e9cnico",
        "navGitlab": "Registro GitLab",
        "navRetention": "Pol\u00edtica de Retenci\u00f3n",
        "navCommercial": "SLA Comercial y Mirrors",
        "navKofi": "Apoyar en Ko-fi",
        "navConsulting": "Im\u00e1genes a Medida y Consultor\u00eda",
        "themeDark": "Oscuro",
        "themeLight": "Claro",
        "themeToDarkAria": "Cambiar a tema oscuro",
        "themeToLightAria": "Cambiar a tema claro",
        "heroTitle": "Cat\u00e1logo de Im\u00e1genes de Contenedores FNX Labs",
        "leadP1": "Im\u00e1genes de contenedores Debian 13 (",
        "leadP2": ") endurecidas y reconstruidas diariamente por ",
        "leadMaintainer": "Daniel G. Cosenza de FNX Labs",
        "leadP3": ". Cada digest publicado exige ",
        "leadCveGate": "0 CVEs corregibles de cualquier severidad",
        "leadP4": " (Trivy + Grype sobre SBOM), verificaci\u00f3n de eficiencia con Dive, firma sin clave con ",
        "leadP5": ", atestaci\u00f3n con ",
        "leadSboms": "SBOMs SPDX y CycloneDX",
        "leadP6": " y procedencia ",
        "leadP7": ", replicadas con digests multi-arch id\u00e9nticos en ",
        "leadAnd": " y ",
        "leadImpact": "Impacto y M\u00e9tricas",
        "kpiSectionAria": "Resumen del cat\u00e1logo",
        "kpiRepos": "Repositorios ({0} Im\u00e1genes de Contenedores)",
        "kpiPassingCi": "CI Diario Exitoso",
        "kpiZeroCve": "Cero CVEs Corregibles (Todas las Severidades)",
        "kpiSigned": "Firmadas con Cosign OIDC",
        "kpiMultiArch": "Multi-Arch (amd64 + arm64)",
        "kpiBestPractices": "OpenSSF Best Practices Aprobados",
        "kpiRootless": "Rootless Nativas (+{0} reducen privs.)",
        "kpiPulls": "Descargas (Hub {0} \u00b7 GHCR {1})",
        "kpiStars": "\u2605 {0} Estrellas (GH {1} \u00b7 Hub {2} \u00b7 GL {3})",
        "searchPlaceholder": "Filtrar por nombre, prop\u00f3sito o palabra clave",
        "searchTitle": "Presiona / para enfocar",
        "searchAria": "Filtrar im\u00e1genes",
        "catFilterAria": "Filtrar por categor\u00eda",
        "catAll": "Todas las categor\u00edas",
        "cat_web-proxy": "Web y Proxy Inverso",
        "cat_databases": "Bases de Datos y Cach\u00e9",
        "cat_networking": "Redes, DNS y VPN",
        "cat_monitoring": "Observabilidad y Alertas",
        "cat_devops": "DevOps, Git y Herramientas",
        "cat_cloud-files": "Nube, Docs y Archivos",
        "cat_media-home": "Multimedia y Dom\u00f3tica",
        "cat_desktop-vm": "Escritorios Web, Remoto y VMs",
        "cat_gaming-retro": "Gaming y Retro",
        "compSummary": "Incluye {0} im\u00e1genes (ver funci\u00f3n de cada una)",
        "tableRegionAria": "Tabla del cat\u00e1logo de im\u00e1genes de contenedores",
        "chipAll": "Todos",
        "chipPassing": "CI Exitoso",
        "chipSigned": "Firmadas",
        "chipMulti": "Multi-Arch",
        "chipZero": "0 CVEs Corregibles",
        "chipRootless": "Rootless",
        "chipOss": "OSS Puro",
        "resultCount": "Mostrando {0} de {1} repositorios",
        "emptyState": "Ning\u00fan repositorio coincide con la b\u00fasqueda o el filtro actual.",
        "thImage": "Imagen",
        "thVersion": "Versi\u00f3n / Base",
        "thArch": "Arquitecturas",
        "thCi": "CI Diario",
        "thCve": "Control CVE",
        "thSupply": "Cadena de Suministro",
        "thOpenssf": "OpenSSF",
        "thLicenses": "Licencias",
        "btnVerify": "Verificar",
        "btnCopy": "Copiar",
        "btnCopied": "Copiado",
        "rowReleases": "Lanzamientos",
        "rowBuilt": "Compilada {0}",
        "rowStarsAria": "{0} estrellas (GitHub {1}, Docker Hub {2})",
        "hubPullsTitle": "Docker Hub: {0} descargas",
        "ghcrPullsTitle": "GHCR: {0} descargas",
        "rtRootlessTitle": "Se ejecuta de forma nativa como usuario OCI sin root {0}",
        "rtDropsPrivs": "Reduce privs.",
        "rtDropsPrivsTitle": "Inicia como root para inicializar y reduce privilegios a usuario sin root",
        "rtRootTitle": "Requiere privilegios root en tiempo de ejecuci\u00f3n",
        "ciPassing": "exitoso",
        "ciFailing": "con fallos",
        "ciRebuildRunning": "reconstrucci\u00f3n en curso",
        "cveZeroFixable": "0 corregibles (toda sev.)",
        "cveUnfixed": "{0} sin parche upstream",
        "cveFixable": "{0} corregibles",
        "scorecardAria": "OpenSSF Scorecard {0} de 10",
        "bpPassing": "Best Practices: aprobado",
        "bpSilver": "Best Practices: plata",
        "bpGold": "Best Practices: oro",
        "bpUnregistered": "Best Practices: sin registrar",
        "licPkg": "emp.: {0}",
        "licUp": "orig.: {0}",
        "licUpWrapper": "orig.: {0} (envoltorio)",
        "licSeeRepo": "orig.: ver repo",
        "detPullLabel": "Descarga fijada por digest (Hub \u00b7 GHCR \u00b7 GitLab)",
        "detCosignLabel": "Verificaci\u00f3n Cosign OIDC",
        "detSlsaLabel": "Verificaci\u00f3n de procedencia SLSA Build L3",
        "detCopyPullAria": "Copiar comandos pull para {0}",
        "detCopyCosignAria": "Copiar comando de verificaci\u00f3n Cosign para {0}",
        "detCopySlsaAria": "Copiar comando de atestaci\u00f3n SLSA para {0}",
        "commHeading": "Soporte Comercial, Mirrors Inmutables e Im\u00e1genes a Medida",
        "commPill": "FNX Labs \u00b7 SLA Comercial e Ingenier\u00eda B2B",
        "commLeadP1": "Los {0} repositorios p\u00fablicos siguen siendo ",
        "commLeadStrong1": "licenciados bajo MIT y gratuitos para descargar para siempre",
        "commLeadP2": ". Para equipos de ingenier\u00eda que requieren inmutabilidad de digests multianual, SLAs garantizados de respuesta ante CVEs o compilaciones endurecidas para stacks privados, ",
        "commLeadP3": " ofrece opciones comerciales de alcance fijo sin dependencia de proveedor.",
        "t1Pill": "Gratis \u00b7 MIT",
        "t1Title": "Comunidad",
        "t1Unit": "para siempre",
        "t1Li1Strong": "{0} repos / {1} im\u00e1genes",
        "t1Li1Rest": " en Docker Hub, GHCR y GitLab",
        "t1Li2Mid": " y etiquetas de serie conservadas siempre \u00b7 reconstrucciones diarias ",
        "t1Li2End": "",
        "t1Li3Strong": "Retenci\u00f3n m\u00f3vil de 30 d\u00edas",
        "t1Li3Mid": " para instant\u00e1neas (",
        "t1Li3Link": "Pol\u00edtica de Retenci\u00f3n",
        "t1Li4": "Cosign OIDC sin clave, SBOM SPDX/CycloneDX y SLSA L3",
        "t1Cta1": "Explorar Im\u00e1genes P\u00fablicas",
        "t2Pill": "Resuelve Purga de 30d",
        "t2Title": "Mirror Inmutable para Equipos",
        "t2Unit": "/ mes",
        "t2Li1Pre": "Mirror OCI privado con retenci\u00f3n de digests ",
        "t2Li1Mid": " fijados durante ",
        "t2Li1Strong": "12\u201324 meses",
        "t2Li2Pre": "Cubre la ventana p\u00fablica de purga de 30 d\u00edas documentada en ",
        "t2Li3": "Avisos proactivos de CVEs y cambios incompatibles upstream",
        "t2Li4": "Conserva firmas Cosign, SBOMs y atestaciones SLSA L3",
        "t2Cta1": "Solicitar Acceso al Mirror",
        "ctaServiceDetails": "Detalles del Servicio",
        "t3Pill": "Hasta 3 Im\u00e1genes",
        "t3Title": "SLA de Im\u00e1genes Endurecidas a Medida",
        "t3Li1Pre": "Compilaciones endurecidas multi-arch (",
        "t3Li1End": ") dedicadas para tu stack",
        "t3Li2Strong": "SLA de reconstrucci\u00f3n <48h ante CVEs cr\u00edticos",
        "t3Li2End": " con compuertas bloqueantes Trivy + Grype",
        "t3Li3": "Paquetes listos para auditor\u00eda con SBOM SPDX/CycloneDX y SLSA Build L3",
        "t3Li4": "Entrega en registro OCI privado y canal directo con el mantenedor",
        "t3Cta1": "Consultar por SLA",
        "t4Pill": "Fijo \u00b7 7\u201310 D\u00edas",
        "t4Title": "Sprint de Endurecimiento de Cadena de Suministro",
        "t4Unit": "fijo",
        "t4Li1Pre": "Endurecimiento de hasta ",
        "t4Li1Strong": "6 im\u00e1genes productivas propias",
        "t4Li1End": " en 7\u201310 d\u00edas h\u00e1biles junto a FNX Labs",
        "t4Li2Pre": "Refactorizaci\u00f3n rootless en Debian 13 / ",
        "t4Li2End": ", 0 CVEs corregibles y Dive >=95%",
        "t4Li3": "Cosign OIDC automatizado, SBOMs, SLSA L3 y workflows CI fijados por SHA",
        "t4Li4": "Documentaci\u00f3n completa de entrega y mejora en OpenSSF Scorecard",
        "t4Cta1": "Reservar Sprint de Endurecimiento",
        "t4Cta2": "Ver Todos los Sprints",
        "paySponsorTitle": "Patrocinar v\u00eda Ko-fi, Patreon o PayPal.Me",
        "paySponsorPill": "\u00danico o Mensual",
        "paySponsorDesc": "Apoya el mantenimiento diario de im\u00e1genes endurecidas v\u00eda Ko-fi (PayPal o tarjeta), Patreon o PayPal.Me. Tambi\u00e9n ofrecemos facturaci\u00f3n directa en USD por PayPal para planes SLA comerciales y sprints de endurecimiento.",
        "payCryptoPill": "Solo BNB Smart Chain (BEP20)",
        "payCopyAddrAria": "Copiar direcci\u00f3n BNB Smart Chain BEP20",
        "payCryptoWarnPre": "Env\u00eda \u00fanicamente por la red BNB Smart Chain (BEP20). \u00bfNecesitas una direcci\u00f3n nativa de BTC o ADA? ",
        "payCryptoWarnLink": "Solicitar por email",
        "commNoteStrong": "Consultas directas y patrocinio:",
        "commNoteMid": " \u00b7 Ingenier\u00eda B2B de alcance fijo y SLAs en ",
        "commNoteEnd": " \u00b7 Sin dependencia recurrente - todos los pipelines y Dockerfiles permanecen en tus repositorios.",
        "retHeading": "Pol\u00edtica de Retenci\u00f3n y Limpieza de Im\u00e1genes",
        "retCadencePill": "Limpieza semanal \u00b7 {0}",
        "retLeadP1": "Debido a que cada repositorio se reconstruye diariamente con ",
        "retLeadP2": " en ",
        "retLeadAnd": " y ",
        "retLeadP3": ", la limpieza semanal automatizada elimina instant\u00e1neas hist\u00f3ricas vencidas conservando todas las etiquetas activas, puntos de rollback, manifiestos multi-arch hijos y atestaciones Cosign/SBOM/SLSA.",
        "retI1Title": "Etiquetas flotantes y de serie",
        "retI1Pill": "Conservadas siempre",
        "retI1Desc": " - nunca se eliminan; se actualizan a diario tras superar todas las compuertas de seguridad.",
        "retI2Title": "Etiquetas de versi\u00f3n upstream",
        "retI2Pill": "Actual + 2 previas",
        "retI2DescP1": "Las etiquetas de versi\u00f3n (por ej. ",
        "retI2DescP2": ") conservan al menos las ",
        "retI2DescStrong1": "3 versiones m\u00e1s recientes",
        "retI2DescP3": " por rama y un m\u00ednimo de ",
        "retI2DescStrong2": "30 d\u00edas",
        "retI3Title": "Instant\u00e1neas diarias con fecha",
        "retI3Pill": "30 d\u00edas \u00b7 m\u00edn. 14",
        "retI3DescP1": "Las etiquetas con fecha (",
        "retI3DescP2": ") se purgan tras ",
        "retI3DescStrong1": "30 d\u00edas",
        "retI3DescP3": ", conservando siempre al menos las ",
        "retI3DescStrong2": "14 m\u00e1s recientes",
        "retI3DescP4": " compilaciones diarias por rama.",
        "retI4Title": "SHA de commit y sin etiqueta",
        "retI4Pill": "14 d\u00edas \u00b7 m\u00edn. 7",
        "retI4DescP1": "Las etiquetas de staging (",
        "retI4DescP2": ") expiran tras ",
        "retI4DescStrong1": "14 d\u00edas",
        "retI4DescP3": " (m\u00edn. 7 conservadas). Las capas sin etiqueta reemplazadas y referrers sin referencia expiran tras ",
        "retI4DescStrong2": "14 d\u00edas",
        "retI4DescP4": "; los manifiestos hijos activos y las firmas est\u00e1n protegidos.",
        "retNoteStrong1": "Gu\u00eda para consumidores:",
        "retNoteP1": " Los lanzamientos de GitHub (checksums firmados, SBOMs SPDX/CycloneDX y paquetes SLSA L3) se conservan ",
        "retNoteStrong2": "indefinidamente",
        "retNoteP2": ". Si fijas im\u00e1genes mediante digest inmutable ",
        "retNoteP3": " por m\u00e1s de 30 d\u00edas sin rotar, replica los digests verificados en un registro privado o utiliza el ",
        "retNoteLink": "Mirror Inmutable para Equipos",
        "retNoteP4": " (retenci\u00f3n de digests de 12\u201324 meses). Especificaci\u00f3n completa: ",
        "footMaintained": "Mantenido por ",
        "footFrom": " de ",
        "footServices": "Servicios B2B",
        "footContact": "Contacto",
        "footMit": "Empaquetado bajo licencia MIT",
        "footSnapshot": "Instant\u00e1nea ",
        "footRebuildOne": " ({0} reconstrucci\u00f3n diaria en curso; el estado muestra la \u00faltima ejecuci\u00f3n completada)",
        "footRebuildMany": " ({0} reconstrucciones diarias en curso; el estado muestra la \u00faltima ejecuci\u00f3n completada)",
        "footSource": "C\u00f3digo fuente",
        "backToTop": "Volver arriba",
    },
}

_CATALOG_I18N_JSON = json.dumps(CATALOG_I18N, ensure_ascii=False, separators=(",", ":"))

CATALOG_JS = (
    '(function(){"use strict";const TK="fnx-theme",LK="fnx_lang",DEFAULT_LANG="en",'
    'DICT=' + _CATALOG_I18N_JSON + ','
    'root=document.documentElement,tBtn=document.getElementById("theme-toggle"),'
    'mq=window.matchMedia("(prefers-color-scheme: light)"),copyTimers=new WeakMap();'
    'let activeLang=DEFAULT_LANG;'
    'function hasKey(obj,key){return Boolean(key&&Object.prototype.hasOwnProperty.call(obj,key))}'
    'function fmt(tpl,vals){let out=String(tpl||"");for(let i=0;i<vals.length;i++){out=out.split("{"+i+"}").join(vals[i])}return out}'
    'function locVal(key,val,code){if(code==="es"&&key==="retCadencePill"&&val.indexOf("Sundays ")===0){return"Domingos "+val.slice(8)}return val}'
    'function getVals(el,key,code){const vals=[];for(let i=1;i<=4;i++){const v=el.getAttribute("data-v"+i);if(v===null)break;vals.push(locVal(key,v,code))}return vals}'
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
    'function syncBtn(th){if(!tBtn)return;const isL=th==="light",t=DICT[activeLang];'
    'tBtn.textContent=isL?t.themeDark:t.themeLight;'
    'tBtn.setAttribute("aria-label",isL?t.themeToDarkAria:t.themeToLightAria);'
    'tBtn.setAttribute("aria-pressed",String(isL))}'
    'function apTh(th,sv){root.dataset.theme=th;if(sv)wrSv(th);syncBtn(th)}'
    'const initSv=rdSv();if(initSv)apTh(initSv,false);else syncBtn(curTh());'
    'if(tBtn){tBtn.addEventListener("click",function(){apTh((root.dataset.theme||curTh())==="light"?"dark":"light",true)})}'
    'document.addEventListener("visibilitychange",function(){if(document.visibilityState!=="visible")return;'
    'const s=rdSv();if(s&&s!==root.dataset.theme)apTh(s,false)});'
    'if(mq.addEventListener){mq.addEventListener("change",function(){if(!rdSv()){delete root.dataset.theme;syncBtn(curTh())}})}'
    'let activeFilter="all";const q=document.getElementById("q"),catSel=document.getElementById("cat-filter"),countEl=document.getElementById("result-count"),'
    'toolbar=document.querySelector(".toolbar"),tbody=document.getElementById("rows"),'
    'emptyRow=document.getElementById("empty-row");let rows=null;'
    'function getRows(){return rows||(rows=tbody?tbody.querySelectorAll("tr.img-row"):[])}'
    'function copyText(cBtn,text){if(!text)return;const done=function(){'
    'const prev=copyTimers.get(cBtn);if(prev)window.clearTimeout(prev);'
    'cBtn.textContent=DICT[activeLang].btnCopied;cBtn.classList.add("copied");'
    'copyTimers.set(cBtn,window.setTimeout(function(){'
    'cBtn.textContent=DICT[activeLang].btnCopy;cBtn.classList.remove("copied");copyTimers.delete(cBtn)},1600))};'
    'if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(text).then(done).catch(function(){})}'
    'function apply(){if(!q||!tbody)return;const term=(q.value||"").trim().toLowerCase(),catVal=catSel?catSel.value:"all",list=getRows();let shown=0;'
    'for(let i=0;i<list.length;i++){const tr=list[i],detBtn=tr.querySelector(".btn-verify"),'
    'det=detBtn?document.getElementById(detBtn.dataset.target):null;let ok=true;'
    'const hay=tr.dataset.search||((tr.dataset.name||"")+" "+(tr.dataset.desc||""));'
    'if(term&&!hay.includes(term))ok=false;'
    'if(catVal!=="all"&&tr.dataset.cat!==catVal)ok=false;'
    'if(activeFilter==="passing"&&tr.dataset.ci!=="success")ok=false;'
    'if(activeFilter==="signed"&&tr.dataset.signed!=="1")ok=false;'
    'if(activeFilter==="multi"&&tr.dataset.multi!=="1")ok=false;'
    'if(activeFilter==="zero"&&tr.dataset.zero!=="1")ok=false;'
    'if(activeFilter==="oss"&&tr.dataset.oss!=="1")ok=false;'
    'if(activeFilter==="rootless"&&tr.dataset.runtime!=="rootless")ok=false;'
    'tr.hidden=!ok;if(ok)shown+=1;if(!ok&&det){det.hidden=true;if(detBtn)detBtn.setAttribute("aria-expanded","false")}}'
    'if(emptyRow)emptyRow.hidden=!(list.length>0&&shown===0);'
    'if(countEl)countEl.textContent=fmt(DICT[activeLang].resultCount,[String(shown),String(list.length)])}'
    'function syncLangBtns(code){document.querySelectorAll(".lang-btn").forEach(function(btn){'
    'const active=btn.getAttribute("data-lang")===code;'
    'btn.classList.toggle("is-active",active);btn.setAttribute("aria-pressed",active?"true":"false")})}'
    'function applyLanguage(lang,persist){const code=lang==="es"?"es":"en";activeLang=code;const t=DICT[code];'
    'const is404=Boolean(document.querySelector(\'[data-i18n="err404Heading"]\'));'
    'root.lang=code;document.title=is404?t.err404PageTitle:t.pageTitle;'
    'if(!is404){const metas=['
    '[\'meta[name="description"]\',t.metaDesc],'
    '[\'meta[property="og:title"]\',t.pageTitle],'
    '[\'meta[property="og:description"]\',t.metaDesc],'
    '[\'meta[property="og:image:alt"]\',t.ogImageAlt],'
    '[\'meta[property="og:locale"]\',t.ogLocale],'
    '[\'meta[name="twitter:title"]\',t.pageTitle],'
    '[\'meta[name="twitter:description"]\',t.metaDesc]];'
    'for(let i=0;i<metas.length;i++){const m=document.querySelector(metas[i][0]);if(m&&metas[i][1])m.setAttribute("content",metas[i][1])}}'
    'document.querySelectorAll("[data-i18n]").forEach(function(el){const k=el.getAttribute("data-i18n");if(hasKey(t,k))el.textContent=t[k]});'
    'document.querySelectorAll("[data-i18n-tpl]").forEach(function(el){const k=el.getAttribute("data-i18n-tpl");if(hasKey(t,k))el.textContent=fmt(t[k],getVals(el,k,code))});'
    'document.querySelectorAll("[data-i18n-placeholder]").forEach(function(el){const k=el.getAttribute("data-i18n-placeholder");if(hasKey(t,k))el.setAttribute("placeholder",t[k])});'
    'document.querySelectorAll("[data-i18n-title]").forEach(function(el){const k=el.getAttribute("data-i18n-title");if(hasKey(t,k))el.setAttribute("title",t[k])});'
    'document.querySelectorAll("[data-i18n-title-tpl]").forEach(function(el){const k=el.getAttribute("data-i18n-title-tpl");if(hasKey(t,k))el.setAttribute("title",fmt(t[k],getVals(el,k,code)))});'
    'document.querySelectorAll("[data-i18n-aria-label]").forEach(function(el){const k=el.getAttribute("data-i18n-aria-label");if(hasKey(t,k))el.setAttribute("aria-label",t[k])});'
    'document.querySelectorAll("[data-i18n-aria-tpl]").forEach(function(el){const k=el.getAttribute("data-i18n-aria-tpl");if(hasKey(t,k))el.setAttribute("aria-label",fmt(t[k],getVals(el,k,code)))});'
    'document.querySelectorAll(".biling-text").forEach(function(el){const v=el.getAttribute("data-"+code);if(v)el.textContent=v});'
    'document.querySelectorAll(".btn-copy").forEach(function(btn){const prev=copyTimers.get(btn);if(prev){window.clearTimeout(prev);copyTimers.delete(btn)}btn.classList.remove("copied");btn.textContent=t.btnCopy});'
    'syncLangBtns(code);syncBtn(root.dataset.theme||curTh());if(q&&tbody)apply();'
    'if(persist){try{localStorage.setItem(LK,code)}catch(_e){}}}'
    'const params=new URLSearchParams(window.location.search),urlLang=(params.get("lang")||"").toLowerCase();'
    'let savedLang="";try{savedLang=(localStorage.getItem(LK)||"").toLowerCase()}catch(_e){}'
    'const initialLang=(urlLang==="es"||urlLang==="en")?urlLang:(savedLang==="es"||savedLang==="en")?savedLang:DEFAULT_LANG;'
    'if(urlLang===DEFAULT_LANG){try{localStorage.setItem(LK,DEFAULT_LANG)}catch(_e){}root.lang=DEFAULT_LANG;syncLangBtns(DEFAULT_LANG);syncBtn(root.dataset.theme||curTh())}'
    'else if(initialLang!==DEFAULT_LANG){applyLanguage(initialLang,urlLang===initialLang)}'
    'else{syncLangBtns(DEFAULT_LANG)}'
    'document.querySelectorAll(".lang-btn").forEach(function(btn){btn.addEventListener("click",function(){'
    'const target=btn.getAttribute("data-lang");if(target==="en"||target==="es"){applyLanguage(target,true);'
    'try{const nextUrl=new URL(window.location.href);if(target!==DEFAULT_LANG)nextUrl.searchParams.set("lang",target);'
    'else nextUrl.searchParams.delete("lang");window.history.replaceState({},"",nextUrl.toString())}catch(_e){}}})});'
    'window.addEventListener("storage",function(ev){if(ev.key===LK&&(ev.newValue==="en"||ev.newValue==="es")&&ev.newValue!==activeLang){applyLanguage(ev.newValue,false)}});'
    'if(q&&toolbar&&tbody){q.addEventListener("input",apply);if(catSel)catSel.addEventListener("change",apply);'
    'document.addEventListener("keydown",function(ev){if(ev.key==="/"&&document.activeElement!==q&&!ev.ctrlKey&&!ev.metaKey&&!ev.altKey){'
    'const tag=(document.activeElement&&document.activeElement.tagName)||"";if(tag!=="INPUT"&&tag!=="TEXTAREA"){ev.preventDefault();q.focus()}}'
    'else if(ev.key==="Escape"&&document.activeElement===q&&q.value){q.value="";apply()}});'
    'toolbar.addEventListener("click",function(ev){const btn=ev.target.closest(".chip");if(!btn)return;'
    'toolbar.querySelectorAll(".chip").forEach(function(c){c.classList.remove("active");c.setAttribute("aria-pressed","false")});'
    'btn.classList.add("active");btn.setAttribute("aria-pressed","true");activeFilter=btn.dataset.filter;apply()});'
    'document.addEventListener("click",function(ev){const vBtn=ev.target.closest(".btn-verify");'
    'if(vBtn){const det=document.getElementById(vBtn.dataset.target);if(!det)return;const next=!det.hidden;'
    'det.hidden=next;vBtn.setAttribute("aria-expanded",String(!next));return}'
    'const cBtn=ev.target.closest(".btn-copy");if(cBtn){if(cBtn.dataset.copy){copyText(cBtn,cBtn.dataset.copy);return}'
    'const box=cBtn.closest(".detail-head");const pre=box&&box.nextElementSibling;'
    'const code=pre?pre.querySelector("code"):null;if(code)copyText(cBtn,code.textContent||"")}})}'
    'const btt=document.querySelector(".back-to-top");if(btt){const show=function(){const vis=window.scrollY>100;'
    'if(!vis&&document.activeElement===btt)btt.blur();'
    'btt.classList.toggle("is-visible",vis);btt.setAttribute("aria-hidden",vis?"false":"true");btt.setAttribute("tabindex",vis?"0":"-1")};'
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


LANG_SWITCHER_HTML = (
    '<nav class="lang-switcher" aria-label="Language selector" data-i18n-aria-label="langNavAria">'
    '<svg class="lang-icon" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" '
    'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
    '<circle cx="12" cy="12" r="10"></circle>'
    '<path d="M2 12h20"></path>'
    '<path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>'
    '</svg>'
    '<button type="button" class="lang-btn is-active" data-lang="en" aria-pressed="true" aria-label="Switch to English">EN</button>'
    '<span class="lang-sep" aria-hidden="true">/</span>'
    '<button type="button" class="lang-btn" data-lang="es" aria-pressed="false" aria-label="Cambiar a Espa\u00f1ol">ES</button>'
    '</nav>'
)


def render_html(catalog: dict[str, Any]) -> str:
    items = catalog["images"]
    summary = catalog["summary"]
    gen_at = html.escape(catalog["generated_at_utc"])
    running = int(summary.get("rebuilds_running") or 0)
    if running == 1:
        rebuild_note = (
            f'<span data-i18n-tpl="footRebuildOne" data-v1="{running}">'
            f' ({running} daily rebuild running; status shows the last completed run)</span>'
        )
    elif running > 1:
        rebuild_note = (
            f'<span data-i18n-tpl="footRebuildMany" data-v1="{running}">'
            f' ({running} daily rebuilds running; status shows the last completed run)</span>'
        )
    else:
        rebuild_note = ""
    retention_sched = (catalog.get("retention_policy") or {}).get("schedule") or {}
    raw_cadence = str(retention_sched.get("cadence") or "Sundays 03:00-06:15 UTC")
    retention_cadence = html.escape(raw_cadence)

    meta_root = IMAGE_METADATA or load_image_metadata()
    meta_cats = _as_mapping(meta_root.get("categories"))
    meta_images = _as_mapping(meta_root.get("images"))
    rows_html: list[str] = []
    for idx, item in enumerate(items):
        name_esc = html.escape(item["name"])
        fallback_meta = _as_mapping(meta_images.get(item["name"]))
        raw_desc = item.get("description") or "Hardened Debian 13 container image"
        desc_esc = html.escape(raw_desc)
        cat_slug = sanitize_text(item.get("category") or fallback_meta.get("category"))
        cat_info = _as_mapping(meta_cats.get(cat_slug))
        cat_en = sanitize_text(item.get("category_en") or cat_info.get("en"))
        cat_es = sanitize_text(item.get("category_es") or cat_info.get("es"))
        purpose_en = sanitize_text(item.get("purpose_en") or fallback_meta.get("purpose_en")) or sanitize_text(raw_desc)
        purpose_es = sanitize_text(item.get("purpose_es") or fallback_meta.get("purpose_es")) or purpose_en
        purpose_en_esc = html.escape(purpose_en)
        purpose_es_esc = html.escape(purpose_es)
        cat_pill_html = ""
        if cat_slug and f"cat_{cat_slug}" in CATALOG_I18N["en"]:
            cat_pill_html = f'<span class="pill cat-pill" data-i18n="cat_{html.escape(cat_slug)}">{html.escape(cat_en or CATALOG_I18N["en"][f"cat_{cat_slug}"])}</span>'
        raw_comps = _as_mapping(item.get("components")) or _as_mapping(fallback_meta.get("components"))
        comp_html = ""
        comp_search_parts: list[str] = []
        hub_imgs_for_comp = item.get("hub_images") or []
        if len(hub_imgs_for_comp) > 1 and raw_comps:
            comp_lis: list[str] = []
            for h in hub_imgs_for_comp:
                cdata = _as_mapping(raw_comps.get(h))
                cen = sanitize_text(cdata.get("purpose_en"))
                ces = sanitize_text(cdata.get("purpose_es")) or cen
                if cen:
                    comp_search_parts.extend([h, cen, ces])
                    comp_lis.append(
                        f'<li><code>{html.escape(h)}</code>: '
                        f'<span class="biling-text" data-en="{html.escape(cen)}" data-es="{html.escape(ces)}">{html.escape(cen)}</span></li>'
                    )
            if comp_lis:
                comp_cnt = len(comp_lis)
                comp_html = (
                    f'<details class="comp-details">'
                    f'<summary data-i18n-tpl="compSummary" data-v1="{comp_cnt}">Includes {comp_cnt} images (view what each does)</summary>'
                    f'<ul class="comp-list">{"".join(comp_lis)}</ul>'
                    f'</details>'
                )
        search_blob = " ".join(
            p for p in [
                item["name"],
                " ".join(hub_imgs_for_comp),
                cat_slug,
                cat_en,
                cat_es,
                purpose_en,
                purpose_es,
                raw_desc,
                " ".join(comp_search_parts),
            ]
            if p
        ).lower()
        search_blob_esc = html.escape(search_blob)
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
            ci_badge = f'<a class="pill ok" href="{ci_url}" target="_blank" rel="noopener noreferrer" data-i18n="ciPassing">passing</a>'
        elif ci == "failure":
            ci_badge = f'<a class="pill fail" href="{ci_url}" target="_blank" rel="noopener noreferrer" data-i18n="ciFailing">failing</a>'
        else:
            ci_badge = f'<a class="pill muted" href="{ci_url}" target="_blank" rel="noopener noreferrer">N/A</a>'
        if item.get("ci_updated"):
            ci_badge += f'<span class="sub nowrap">{html.escape(item["ci_updated"][:10])}</span>'
        if item.get("ci_rebuild_running"):
            ci_badge += '<span class="sub" data-i18n="ciRebuildRunning">rebuild running</span>'

        fixable = item["fixable_critical_high"]
        unfixed = item["unfixed_cve_count"]
        if fixable is None:
            cve_html = '<span class="pill muted">N/A</span>'
            zero_fix = False
        elif fixable == 0:
            zero_fix = True
            unfix_note = (
                f'<span class="sub nowrap" data-i18n-tpl="cveUnfixed" data-v1="{unfixed}">{unfixed} upstream-unfixed</span>'
                if unfixed is not None
                else ""
            )
            cve_html = f'<span class="pill ok" data-i18n="cveZeroFixable">0 fixable (all sev)</span>{unfix_note}'
        else:
            zero_fix = False
            cve_html = f'<span class="pill fail" data-i18n-tpl="cveFixable" data-v1="{fixable}">{fixable} fixable</span>'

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
                f'aria-label="OpenSSF Scorecard {sc_val:.1f} out of 10" '
                f'data-i18n-aria-tpl="scorecardAria" data-v1="{sc_val:.1f}">Scorecard {sc_val:.1f}</a>'
            )
        else:
            scorecard_html = f'<a class="pill muted" href="{sc_url}" target="_blank" rel="noopener noreferrer">Scorecard N/A</a>'
        bp_level = item.get("bestpractices_level") or ""
        bp_url = _safe_https_url(item.get("bestpractices_url"), "")
        bp_key_map = {"passing": "bpPassing", "silver": "bpSilver", "gold": "bpGold"}
        if bp_url and bp_level:
            bp_cls = "ok" if bp_level in ("passing", "silver", "gold") else "muted"
            bp_i18n = f' data-i18n="{bp_key_map[bp_level]}"' if bp_level in bp_key_map else ""
            scorecard_html += (
                f' <a class="pill {bp_cls}" href="{html.escape(bp_url)}" target="_blank" '
                f'rel="noopener noreferrer"{bp_i18n}>Best Practices: {html.escape(bp_level)}</a>'
            )
        else:
            scorecard_html += ' <span class="pill muted" data-i18n="bpUnregistered">Best Practices: unregistered</span>'

        pkg_lic = html.escape(item["packaging_license"] or "MIT")
        up_lic_raw = item["upstream_license"] or ""
        is_oss = "proprietary" not in up_lic_raw.lower()
        if not up_lic_raw:
            up_pill = '<span class="pill muted" data-i18n="licSeeRepo">up: see repo</span>'
        elif is_oss:
            up_lic = html.escape(up_lic_raw)
            up_pill = f'<span class="pill muted" data-i18n-tpl="licUp" data-v1="{up_lic}">up: {up_lic}</span>'
        else:
            up_lic = html.escape(up_lic_raw)
            up_pill = f'<span class="pill warn" data-i18n-tpl="licUpWrapper" data-v1="{up_lic}">up: {up_lic} (wrapper)</span>'
        lic_html = f'<span class="pill info" data-i18n-tpl="licPkg" data-v1="{pkg_lic}">pkg: {pkg_lic}</span> {up_pill}'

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
            rt_user_esc = html.escape(rt_user or "non-root")
            rt_pill = (
                f'<div class="sub"><span class="pill ok" '
                f'title="Runs natively as non-root OCI user {rt_user_esc}" '
                f'data-i18n-title-tpl="rtRootlessTitle" data-v1="{rt_user_esc}">'
                f'{html.escape(rt_lbl)}</span></div>'
            )
        elif rt_mode == "drops-privileges":
            rt_pill = (
                '<div class="sub"><span class="pill info" '
                'title="Starts as root for init/bind, drops privileges to non-root" '
                'data-i18n="rtDropsPrivs" data-i18n-title="rtDropsPrivsTitle">Drops privs</span></div>'
            )
        else:
            rt_pill = (
                '<div class="sub"><span class="pill warn" '
                'title="Requires root privileges at runtime" '
                'data-i18n-title="rtRootTitle">Root</span></div>'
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
            hub_title = (
                f' title="Docker Hub: {dh_pulls_row:,} pulls" data-i18n-title-tpl="hubPullsTitle" data-v1="{dh_pulls_row:,}"'
                if dh_pulls_row > 0
                else ""
            )
            ghcr_title = (
                f' title="GHCR: {ghcr_pulls_row:,} pulls" data-i18n-title-tpl="ghcrPullsTitle" data-v1="{ghcr_pulls_row:,}"'
                if ghcr_pulls_row > 0
                else ""
            )
            hub_link_html = f'<a href="{hub_url}" target="_blank" rel="noopener noreferrer"{hub_title}>Docker Hub</a>'
            ghcr_link_html = f'<a href="{ghcr_url}" target="_blank" rel="noopener noreferrer"{ghcr_title}>GHCR</a>'
            gl_link_html = f'<a href="{gitlab_url}" target="_blank" rel="noopener noreferrer">GitLab</a>'

        gh_stars = int(item.get("github_stars") or 0)
        dh_stars = int(item.get("dockerhub_stars") or 0)
        row_stars = gh_stars + dh_stars
        star_pill = (
            f'<span class="pill warn" title="GitHub: {gh_stars} · Docker Hub: {dh_stars}" '
            f'aria-label="{row_stars} stars (GitHub {gh_stars}, Docker Hub {dh_stars})" '
            f'data-i18n-aria-tpl="rowStarsAria" data-v1="{row_stars}" data-v2="{gh_stars}" data-v3="{dh_stars}">&#9733; {row_stars}</span>'
            if row_stars > 0
            else ""
        )
        rel_tag_part = f' ({html.escape(item["release_tag"])})' if item["release_tag"] else ""

        rows_html.append(
            f'<tr class="img-row" data-name="{name_esc.lower()}" data-desc="{desc_esc.lower()}" '
            f'data-cat="{html.escape(cat_slug)}" data-search="{search_blob_esc}" '
            f'data-ci="{html.escape(ci)}" data-signed="{"1" if item["signed"] else "0"}" '
            f'data-multi="{"1" if multi else "0"}" data-zero="{"1" if zero_fix else "0"}" '
            f'data-oss="{"1" if is_oss else "0"}" data-runtime="{html.escape(rt_mode)}">'
            f'<td><div class="img-title"><a href="{repo_url}" target="_blank" rel="noopener noreferrer">{name_esc}</a>'
            f'{cat_pill_html}{star_pill}'
            f'<button class="btn-verify" type="button" data-target="det-{idx}" aria-expanded="false" data-i18n="btnVerify">Verify</button></div>'
            f'<div class="desc biling-text" data-en="{purpose_en_esc}" data-es="{purpose_es_esc}">{purpose_en_esc}</div>'
            f'{comp_html}'
            f'<div class="links">{hub_link_html} · {ghcr_link_html} · {gl_link_html} · '
            f'<a href="{rel_url}" target="_blank" rel="noopener noreferrer"><span data-i18n="rowReleases">Releases</span>{rel_tag_part}</a></div></td>'
            f'<td><div class="mono">{ver_esc}</div><div class="sub">{deb_esc}</div><div class="sub nowrap" data-i18n-tpl="rowBuilt" data-v1="{bdate}">Built {bdate}</div>{rt_pill}</td>'
            f'<td><div class="mono">{html.escape(arch_short)}</div>{size_sub}</td>'
            f'<td>{ci_badge}</td><td>{cve_html}</td>'
            f'<td class="wrap-pills">{supply_html}</td>'
            f'<td class="wrap-pills">{scorecard_html}</td>'
            f'<td class="wrap-pills">{lic_html}</td></tr>'
            f'<tr id="det-{idx}" class="detail-row" hidden><td colspan="8"><div class="detail-grid">'
            f'<div><div class="detail-head"><div class="detail-label" data-i18n="detPullLabel">Pinned pull (Hub · GHCR · GitLab)</div>'
            f'<button class="btn-copy" type="button" aria-label="Copy pull commands for {name_esc}" data-i18n="btnCopy" data-i18n-aria-tpl="detCopyPullAria" data-v1="{name_esc}">Copy</button></div>'
            f'<pre><code>{html.escape(pull_cmd)}</code></pre></div>'
            f'<div><div class="detail-head"><div class="detail-label" data-i18n="detCosignLabel">Cosign OIDC verification</div>'
            f'<button class="btn-copy" type="button" aria-label="Copy Cosign verification command for {name_esc}" data-i18n="btnCopy" data-i18n-aria-tpl="detCopyCosignAria" data-v1="{name_esc}">Copy</button></div>'
            f'<pre><code>{html.escape(verify_cmd)}</code></pre></div>'
            f'<div><div class="detail-head"><div class="detail-label" data-i18n="detSlsaLabel">SLSA Build L3 provenance verification</div>'
            f'<button class="btn-copy" type="button" aria-label="Copy SLSA attestation command for {name_esc}" data-i18n="btnCopy" data-i18n-aria-tpl="detCopySlsaAria" data-v1="{name_esc}">Copy</button></div>'
            f'<pre><code>{html.escape(attest_cmd)}</code></pre></div>'
            f'</div></td></tr>'
        )

    css_ver = _asset_ver(CATALOG_CSS)
    init_ver = _asset_ver(THEME_INIT_JS)
    js_ver = _asset_ver(CATALOG_JS)
    total_hub_imgs = summary.get("total_hub_images", summary["total_images"])
    drops_privs_cnt = summary.get("drops_privileges_images", 0)
    dh_pulls_fmt = format_compact_count(int(summary.get("dockerhub_pulls") or 0))
    ghcr_pulls_fmt = format_compact_count(int(summary.get("ghcr_pulls") or 0))
    total_pulls_fmt = format_compact_count(
        int(summary.get("total_pulls") or (int(summary.get("dockerhub_pulls") or 0) + int(summary.get("ghcr_pulls") or 0)))
    )
    total_stars_val = summary.get("total_stars", 0)
    gh_stars_val = summary.get("github_stars", 0)
    dh_stars_val = summary.get("dockerhub_stars", 0)
    gl_stars_val = summary.get("gitlab_stars", 0)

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
  <meta property="og:locale" content="en_US">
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
  <a class="skip-link" href="#catalog" data-i18n="skipToCatalog">Skip to catalog</a>
  <div class="wrap">
    <header>
      <div class="header-bar">
        <nav class="eco-nav" aria-label="FNX Labs Ecosystem" data-i18n-aria-label="ecoNavAria">
          <a class="eco-link" href="https://www.fnxlabs.net.ar/" target="_blank" rel="noopener noreferrer">FNX Labs</a>
          <a class="eco-link" href="https://danielcosenza.com/" target="_blank" rel="noopener noreferrer" data-i18n="navBlog">Engineering Blog</a>
          <a class="eco-link" href="https://github.com/dgcosenza" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a class="eco-link" href="https://hub.docker.com/u/dgcosenza" target="_blank" rel="noopener noreferrer">Docker Hub</a>
          <a class="eco-link" href="https://github.com/dgcosenza?tab=packages" target="_blank" rel="noopener noreferrer">GHCR</a>
          <a class="eco-link" href="https://gitlab.com/dgcosenza/containers/container_registry" target="_blank" rel="noopener noreferrer" data-i18n="navGitlab">GitLab Registry</a>
          <a class="eco-link" href="#retention-policy" data-i18n="navRetention">Retention Policy</a>
          <a class="eco-link eco-cta" href="#commercial" data-i18n="navCommercial">Commercial SLA &amp; Mirrors</a>
          <a class="eco-link" href="https://ko-fi.com/dgcosenza" target="_blank" rel="noopener noreferrer" data-i18n="navKofi">Support on Ko-fi</a>
          <a class="eco-link" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer" data-i18n="navConsulting">Custom Images &amp; Consulting</a>
        </nav>
        <div class="header-controls">
          {LANG_SWITCHER_HTML}
          <button id="theme-toggle" class="eco-link eco-theme-btn" type="button" aria-label="Switch to light theme" aria-pressed="false">Light</button>
        </div>
      </div>
      <h1 data-i18n="heroTitle">FNX Labs Container Image Catalog</h1>
      <p class="lead"><span data-i18n="leadP1">Hardened, daily-rebuilt Debian 13 (</span><code>trixie-slim</code><span data-i18n="leadP2">) container images maintained by </span><strong data-i18n="leadMaintainer">Daniel G. Cosenza from FNX Labs</strong><span data-i18n="leadP3">. Every published digest is gated on </span><strong data-i18n="leadCveGate">0 fixable CVEs of any severity</strong><span data-i18n="leadP4"> (Trivy + Grype on SBOM), efficiency-checked with Dive, keyless-signed with </span><strong>Cosign OIDC</strong><span data-i18n="leadP5">, attested with </span><strong data-i18n="leadSboms">SPDX &amp; CycloneDX SBOMs</strong><span data-i18n="leadP6"> and </span><strong>SLSA Build L3</strong><span data-i18n="leadP7"> provenance, and mirrored with identical multi-arch digests to </span><a href="https://hub.docker.com/u/dgcosenza" target="_blank" rel="noopener noreferrer">Docker Hub</a>, <a href="https://github.com/dgcosenza?tab=packages" target="_blank" rel="noopener noreferrer">GHCR</a><span data-i18n="leadAnd">, and </span><a href="https://gitlab.com/dgcosenza/containers/container_registry" target="_blank" rel="noopener noreferrer">GitLab Container Registry</a> (<a href="https://github.com/dgcosenza/dgcosenza/blob/main/IMPACT.md" target="_blank" rel="noopener noreferrer" data-i18n="leadImpact">Impact &amp; Metrics</a>).</p>
    </header>

    <main id="catalog">
    <section class="kpis" aria-label="Catalog summary" data-i18n-aria-label="kpiSectionAria">
      <div class="kpi"><div class="kpi-num">{summary['total_images']}</div><div class="kpi-lbl" data-i18n-tpl="kpiRepos" data-v1="{total_hub_imgs}">Repositories ({total_hub_imgs} Container Images)</div></div>
      <div class="kpi"><div class="kpi-num">{summary['passing_ci']} / {summary['total_images']}</div><div class="kpi-lbl" data-i18n="kpiPassingCi">Passing Daily CI</div></div>
      <div class="kpi"><div class="kpi-num">{summary['zero_fixable_cves']}</div><div class="kpi-lbl" data-i18n="kpiZeroCve">Zero Fixable CVEs (All Severities)</div></div>
      <div class="kpi"><div class="kpi-num">{summary['signed_images']}</div><div class="kpi-lbl" data-i18n="kpiSigned">Cosign OIDC Signed</div></div>
      <div class="kpi"><div class="kpi-num">{summary['multi_arch_images']}</div><div class="kpi-lbl" data-i18n="kpiMultiArch">Multi-Arch (amd64 + arm64)</div></div>
      <div class="kpi"><div class="kpi-num">{summary['best_practices_passing']}</div><div class="kpi-lbl" data-i18n="kpiBestPractices">OpenSSF Best Practices Passing</div></div>
      <div class="kpi"><div class="kpi-num">{summary.get('rootless_images', 0)} / {summary['total_images']}</div><div class="kpi-lbl" data-i18n-tpl="kpiRootless" data-v1="{drops_privs_cnt}">Native Rootless (+{drops_privs_cnt} drop privs)</div></div>
      <div class="kpi"><div class="kpi-num">{total_pulls_fmt}</div><div class="kpi-lbl"><span data-i18n-tpl="kpiPulls" data-v1="{dh_pulls_fmt}" data-v2="{ghcr_pulls_fmt}">Pulls (Hub {dh_pulls_fmt} · GHCR {ghcr_pulls_fmt})</span><span class="sub" data-i18n-tpl="kpiStars" data-v1="{total_stars_val}" data-v2="{gh_stars_val}" data-v3="{dh_stars_val}" data-v4="{gl_stars_val}">&#9733; {total_stars_val} Stars (GH {gh_stars_val} · Hub {dh_stars_val} · GL {gl_stars_val})</span></div></div>
    </section>

    <div class="toolbar">
      <input id="q" class="search" type="search" placeholder="Filter by name, purpose, or keyword" title="Press / to focus" aria-label="Filter images" data-i18n-placeholder="searchPlaceholder" data-i18n-title="searchTitle" data-i18n-aria-label="searchAria">
      <select id="cat-filter" class="cat-select" aria-label="Filter by category" data-i18n-aria-label="catFilterAria">
        <option value="all" data-i18n="catAll">All categories</option>
        <option value="web-proxy" data-i18n="cat_web-proxy">Web &amp; Reverse Proxy</option>
        <option value="databases" data-i18n="cat_databases">Databases &amp; Caches</option>
        <option value="networking" data-i18n="cat_networking">Networking, DNS &amp; VPN</option>
        <option value="monitoring" data-i18n="cat_monitoring">Observability &amp; Alerts</option>
        <option value="devops" data-i18n="cat_devops">DevOps, Git &amp; Tooling</option>
        <option value="cloud-files" data-i18n="cat_cloud-files">Cloud, Docs &amp; Files</option>
        <option value="media-home" data-i18n="cat_media-home">Media &amp; Smart Home</option>
        <option value="desktop-vm" data-i18n="cat_desktop-vm">Web Desktops, Remote &amp; VMs</option>
        <option value="gaming-retro" data-i18n="cat_gaming-retro">Gaming &amp; Retro</option>
      </select>
      <button class="chip active" type="button" data-filter="all" aria-pressed="true" data-i18n="chipAll">All</button>
      <button class="chip" type="button" data-filter="passing" aria-pressed="false" data-i18n="chipPassing">Passing CI</button>
      <button class="chip" type="button" data-filter="signed" aria-pressed="false" data-i18n="chipSigned">Signed</button>
      <button class="chip" type="button" data-filter="multi" aria-pressed="false" data-i18n="chipMulti">Multi-Arch</button>
      <button class="chip" type="button" data-filter="zero" aria-pressed="false" data-i18n="chipZero">0 Fixable CVEs</button>
      <button class="chip" type="button" data-filter="rootless" aria-pressed="false" data-i18n="chipRootless">Rootless</button>
      <button class="chip" type="button" data-filter="oss" aria-pressed="false" data-i18n="chipOss">Pure OSS</button>
      <span id="result-count" class="result-count" aria-live="polite">Showing {summary['total_images']} of {summary['total_images']} repositories</span>
    </div>

    <div class="table-card" tabindex="0" role="region" aria-label="Container image catalog table" data-i18n-aria-label="tableRegionAria">
      <table>
        <thead>
          <tr>
            <th scope="col" data-i18n="thImage">Image</th>
            <th scope="col" data-i18n="thVersion">Version / Base</th>
            <th scope="col" data-i18n="thArch">Architectures</th>
            <th scope="col" data-i18n="thCi">Daily CI</th>
            <th scope="col" data-i18n="thCve">CVE Gate</th>
            <th scope="col" data-i18n="thSupply">Supply Chain</th>
            <th scope="col" data-i18n="thOpenssf">OpenSSF</th>
            <th scope="col" data-i18n="thLicenses">Licenses</th>
          </tr>
        </thead>
        <tbody id="rows">{''.join(rows_html)}<tr id="empty-row" class="empty-row" hidden><td colspan="8" data-i18n="emptyState">No repositories match the current search or filter.</td></tr></tbody>
      </table>
    </div>

    <section id="commercial" class="commercial-card" aria-labelledby="commercial-heading">
      <div class="commercial-head">
        <h2 id="commercial-heading" data-i18n="commHeading">Commercial Support, Immutable Mirrors &amp; Custom Images</h2>
        <span class="pill accent" data-i18n="commPill">FNX Labs · Commercial SLA &amp; B2B Engineering</span>
      </div>
      <p class="commercial-lead"><span data-i18n-tpl="commLeadP1" data-v1="{summary['total_images']}">All {summary['total_images']} public repositories remain </span><strong data-i18n="commLeadStrong1">MIT-licensed and free to pull forever</strong><span data-i18n="commLeadP2">. For engineering teams requiring multi-year digest immutability, guaranteed CVE response SLAs, or hardened builds for proprietary stacks, </span><strong>FNX Labs</strong><span data-i18n="commLeadP3"> delivers fixed-scope commercial options with zero vendor lock-in.</span></p>
      <div class="commercial-grid">
        <article class="tier-card">
          <div class="tier-top">
            <span class="pill ok" data-i18n="t1Pill">Free · MIT</span>
            <h3 data-i18n="t1Title">Community</h3>
          </div>
          <div class="tier-price">$0 <span class="tier-unit" data-i18n="t1Unit">forever</span></div>
          <ul class="tier-list">
            <li><strong data-i18n-tpl="t1Li1Strong" data-v1="{summary['total_images']}" data-v2="{total_hub_imgs}">{summary['total_images']} repos / {total_hub_imgs} images</strong><span data-i18n="t1Li1Rest"> across Docker Hub, GHCR &amp; GitLab</span></li>
            <li><code>latest</code><span data-i18n="t1Li2Mid"> &amp; series tags kept forever · daily </span><code>--no-cache</code><span data-i18n="t1Li2End"> rebuilds</span></li>
            <li><strong data-i18n="t1Li3Strong">30-day rolling</strong><span data-i18n="t1Li3Mid"> snapshot retention (</span><a href="#retention-policy" data-i18n="t1Li3Link">Retention Policy</a>)</li>
            <li data-i18n="t1Li4">Keyless Cosign OIDC, SPDX/CycloneDX SBOM &amp; SLSA L3</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta-secondary" href="#catalog" data-i18n="t1Cta1">Browse Public Images</a>
            <a class="btn-cta-secondary" href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer">RETENTION.md</a>
          </div>
        </article>
        <article class="tier-card tier-featured">
          <div class="tier-top">
            <span class="pill info" data-i18n="t2Pill">Solves 30d Pruning</span>
            <h3 data-i18n="t2Title">Team Immutable Mirror</h3>
          </div>
          <div class="tier-price">$99 <span class="tier-unit" data-i18n="t2Unit">/ month</span></div>
          <ul class="tier-list">
            <li><span data-i18n="t2Li1Pre">Private OCI mirror retaining pinned </span><code>@sha256:</code><span data-i18n="t2Li1Mid"> digests for </span><strong class="nowrap" data-i18n="t2Li1Strong">12–24 months</strong></li>
            <li><span data-i18n="t2Li2Pre">Directly bridges the 30-day public pruning window documented in </span><a href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer"><code>RETENTION.md</code></a></li>
            <li data-i18n="t2Li3">Proactive CVE &amp; upstream breaking-change advisories</li>
            <li data-i18n="t2Li4">Preserves Cosign signatures, SBOMs &amp; SLSA L3 attestations</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta" href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Team%20Immutable%20Mirror%20(%2499%2Fmo)" data-i18n="t2Cta1">Request Mirror Access</a>
            <a class="btn-cta-secondary" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer" data-i18n="ctaServiceDetails">Service Details</a>
          </div>
        </article>
        <article class="tier-card">
          <div class="tier-top">
            <span class="pill accent" data-i18n="t3Pill">Up to 3 Images</span>
            <h3 data-i18n="t3Title">Custom Hardened Image SLA</h3>
          </div>
          <div class="tier-price">$450 <span class="tier-unit" data-i18n="t2Unit">/ month</span></div>
          <ul class="tier-list">
            <li><span data-i18n="t3Li1Pre">Dedicated multi-arch (</span><code>amd64</code> + <code>arm64</code><span data-i18n="t3Li1End">) hardened builds for your stack</span></li>
            <li><strong data-i18n="t3Li2Strong">&lt;48h critical CVE rebuild SLA</strong><span data-i18n="t3Li2End"> with blocking Trivy + Grype gates</span></li>
            <li data-i18n="t3Li3">Audit-ready SPDX/CycloneDX SBOM &amp; SLSA Build L3 bundles</li>
            <li data-i18n="t3Li4">Private OCI registry delivery &amp; direct maintainer channel</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta" href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Custom%20Hardened%20Image%20SLA%20(%24450%2Fmo)" data-i18n="t3Cta1">Inquire About SLA</a>
            <a class="btn-cta-secondary" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer" data-i18n="ctaServiceDetails">Service Details</a>
          </div>
        </article>
        <article class="tier-card">
          <div class="tier-top">
            <span class="pill ok" data-i18n="t4Pill">Fixed · 7–10 Days</span>
            <h3 data-i18n="t4Title">Supply-Chain Hardening Sprint</h3>
          </div>
          <div class="tier-price">$2,900 <span class="tier-unit" data-i18n="t4Unit">fixed</span></div>
          <ul class="tier-list">
            <li><span data-i18n="t4Li1Pre">Harden up to </span><strong data-i18n="t4Li1Strong">6 of your own production images</strong><span data-i18n="t4Li1End"> in 7–10 business days via FNX Labs</span></li>
            <li><span data-i18n="t4Li2Pre">Rootless Debian 13 / </span><code>scratch</code><span data-i18n="t4Li2End"> refactor, 0 fixable CVEs &amp; Dive &gt;=95%</span></li>
            <li data-i18n="t4Li3">Automated Cosign OIDC, SBOMs, SLSA L3 &amp; SHA-pinned CI workflows</li>
            <li data-i18n="t4Li4">Complete handoff documentation &amp; OpenSSF Scorecard uplift</li>
          </ul>
          <div class="tier-actions">
            <a class="btn-cta" href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Supply-Chain%20Hardening%20Sprint%20(%242%2C900)" data-i18n="t4Cta1">Book Hardening Sprint</a>
            <a class="btn-cta-secondary" href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer" data-i18n="t4Cta2">View All Sprints</a>
          </div>
        </article>
      </div>
      <div class="pay-bar">
        <div class="pay-block">
          <div class="pay-head">
            <h3 data-i18n="paySponsorTitle">Sponsor via Ko-fi, Patreon or PayPal.Me</h3>
            <span class="pill info" data-i18n="paySponsorPill">One-time or Monthly</span>
          </div>
          <p class="pay-desc" data-i18n="paySponsorDesc">Support daily hardened image maintenance via Ko-fi (PayPal or card), Patreon, or PayPal.Me. Direct PayPal USD invoicing is also available for commercial SLA tiers &amp; hardening sprints.</p>
          <div class="pay-actions">
            <a class="btn-cta pay-cta" href="https://ko-fi.com/dgcosenza" target="_blank" rel="noopener noreferrer" data-i18n="navKofi">Support on Ko-fi</a>
            <a class="btn-cta-secondary pay-cta" href="https://www.patreon.com/cw/dgcosenza" target="_blank" rel="noopener noreferrer">Patreon</a>
            <a class="btn-cta-secondary pay-cta" href="https://www.paypal.me/dgcosenza" target="_blank" rel="noopener noreferrer">PayPal.Me</a>
          </div>
        </div>
        <div class="pay-block">
          <div class="pay-head">
            <h3>Crypto (USDC · USDT · BTC (BTCB) · ADA)</h3>
            <span class="pill warn" data-i18n="payCryptoPill">BNB Smart Chain (BEP20) only</span>
          </div>
          <div class="pay-addr-row">
            <code class="pay-addr">0x4B8b80F6718B3Fdf7a20B3F7884701877093EC51</code>
            <button class="btn-copy btn-copy-addr" type="button" data-copy="0x4B8b80F6718B3Fdf7a20B3F7884701877093EC51" aria-label="Copy BNB Smart Chain BEP20 address" data-i18n="btnCopy" data-i18n-aria-label="payCopyAddrAria">Copy</button>
          </div>
          <p class="pay-warn"><span data-i18n="payCryptoWarnPre">Send on BNB Smart Chain (BEP20) network only. Need a native BTC or native ADA address? </span><a href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Native%20BTC%20%2F%20ADA%20Address%20Request" data-i18n="payCryptoWarnLink">Request by email</a>.</p>
        </div>
      </div>
      <p class="commercial-note"><strong data-i18n="commNoteStrong">Direct inquiries &amp; sponsorship:</strong> <a href="mailto:support@fnxlabs.net.ar?subject=FNX%20Labs%20Commercial%20Support%20%26%20Sponsorship">support@fnxlabs.net.ar</a><span data-i18n="commNoteMid"> · Fixed-scope B2B engineering &amp; SLAs at </span><a href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer">fnxlabs.net.ar/#services</a><span data-i18n="commNoteEnd"> · Zero recurring lock-in - all pipelines and Dockerfiles remain in your repositories.</span></p>
    </section>

    <section id="retention-policy" class="policy-card" aria-labelledby="retention-heading">
      <div class="policy-head">
        <h2 id="retention-heading" data-i18n="retHeading">Image Retention &amp; Cleanup Policy</h2>
        <span class="pill info" data-i18n-tpl="retCadencePill" data-v1="{retention_cadence}">Weekly cleanup · {retention_cadence}</span>
      </div>
      <p class="policy-lead"><span data-i18n="retLeadP1">Because every repository rebuilds daily with </span><code>--no-cache</code><span data-i18n="retLeadP2"> across </span><strong>Docker Hub</strong>, <strong>GHCR</strong><span data-i18n="retLeadAnd">, and </span><strong>GitLab Container Registry</strong><span data-i18n="retLeadP3">, automated weekly cleanup prunes expired historical snapshots while preserving all active tags, rollback floors, multi-arch child manifests, and Cosign/SBOM/SLSA attestations.</span></p>
      <div class="policy-grid">
        <div class="policy-item">
          <div class="policy-title"><span data-i18n="retI1Title">Floating &amp; series tags</span><span class="pill ok" data-i18n="retI1Pill">Kept forever</span></div>
          <p class="policy-desc"><code>latest</code>, <code>11.8</code>, <code>12.3</code>, <code>8.4</code>, <code>8</code>, <code>2022-latest</code>, <code>nightly</code><span data-i18n="retI1Desc"> - never deleted; updated daily after passing all security gates.</span></p>
        </div>
        <div class="policy-item">
          <div class="policy-title"><span data-i18n="retI2Title">Upstream version tags</span><span class="pill ok" data-i18n="retI2Pill">Current + 2 prior</span></div>
          <p class="policy-desc"><span data-i18n="retI2DescP1">Version tags (e.g. </span><code>35.0.4</code>, <code>2.4.0</code>, <code>qemu-v11.0.2</code><span data-i18n="retI2DescP2">) retain at least the </span><strong data-i18n="retI2DescStrong1">3 newest versions</strong><span data-i18n="retI2DescP3"> per track and minimum </span><strong data-i18n="retI2DescStrong2">30 days</strong>.</p>
        </div>
        <div class="policy-item">
          <div class="policy-title"><span data-i18n="retI3Title">Daily dated snapshots</span><span class="pill info" data-i18n="retI3Pill">30 days · min 14</span></div>
          <p class="policy-desc"><span data-i18n="retI3DescP1">Date-stamped tags (</span><code>*-YYYYMMDD</code><span data-i18n="retI3DescP2">) are pruned after </span><strong data-i18n="retI3DescStrong1">30 days</strong><span data-i18n="retI3DescP3">, always keeping at least the </span><strong data-i18n="retI3DescStrong2">14 most recent</strong><span data-i18n="retI3DescP4"> daily builds per track.</span></p>
        </div>
        <div class="policy-item">
          <div class="policy-title"><span data-i18n="retI4Title">Commit SHA &amp; untagged</span><span class="pill info" data-i18n="retI4Pill">14 days · min 7</span></div>
          <p class="policy-desc"><span data-i18n="retI4DescP1">Staging tags (</span><code>sha-*</code><span data-i18n="retI4DescP2">) expire after </span><strong data-i18n="retI4DescStrong1">14 days</strong><span data-i18n="retI4DescP3"> (min 7 kept). Superseded untagged layers &amp; unreferenced referrers expire after </span><strong data-i18n="retI4DescStrong2">14 days</strong><span data-i18n="retI4DescP4">; live children &amp; signatures are protected.</span></p>
        </div>
      </div>
      <p class="policy-note"><strong data-i18n="retNoteStrong1">Consumer guidance:</strong><span data-i18n="retNoteP1"> GitHub Releases (signed checksums, SPDX/CycloneDX SBOMs, and SLSA L3 bundles) are kept </span><strong data-i18n="retNoteStrong2">indefinitely</strong><span data-i18n="retNoteP2">. If you pin by immutable </span><code>@sha256:</code><span data-i18n="retNoteP3"> digest for more than 30 days without rotating, mirror verified digests to a private registry or use the </span><a href="#commercial" data-i18n="retNoteLink">Team Immutable Mirror</a><span data-i18n="retNoteP4"> (12–24 month digest retention). Full specification: </span><a href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer">RETENTION.md</a> · <a href="retention-policy.json">retention-policy.json</a>.</p>
    </section>
    </main>

    <footer>
      <div><span data-i18n="footMaintained">Maintained by </span><strong>Daniel G. Cosenza</strong><span data-i18n="footFrom"> from </span><a href="https://www.fnxlabs.net.ar/" target="_blank" rel="noopener noreferrer">FNX Labs</a> · <a href="#commercial" data-i18n="navCommercial">Commercial SLA &amp; Mirrors</a> · <a href="https://ko-fi.com/dgcosenza" target="_blank" rel="noopener noreferrer">Ko-fi</a> · <a href="https://www.patreon.com/cw/dgcosenza" target="_blank" rel="noopener noreferrer">Patreon</a> · <a href="https://www.paypal.me/dgcosenza" target="_blank" rel="noopener noreferrer">PayPal.Me</a> · <a href="https://www.fnxlabs.net.ar/#services" target="_blank" rel="noopener noreferrer" data-i18n="footServices">B2B Services</a> · <a href="https://www.fnxlabs.net.ar/#contact" target="_blank" rel="noopener noreferrer" data-i18n="footContact">Contact</a> · <a href="https://danielcosenza.com/" target="_blank" rel="noopener noreferrer">danielcosenza.com</a> · <span data-i18n="footMit">Packaging licensed under MIT</span></div>
      <div><span data-i18n="footSnapshot">Snapshot </span>{gen_at}{rebuild_note} · <a href="catalog.json">catalog.json</a> · <a href="retention-policy.json">retention-policy.json</a> · <a href="https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md" target="_blank" rel="noopener noreferrer" data-i18n="navRetention">Retention Policy</a> · <a href=".well-known/security.txt">security.txt</a> · <a href="https://github.com/dgcosenza/dgcosenza.github.io" target="_blank" rel="noopener noreferrer" data-i18n="footSource">Source</a></div>
    </footer>
  </div>

  <a href="#" class="back-to-top" aria-label="Back to top" title="Back to top" aria-hidden="true" tabindex="-1" data-i18n-aria-label="backToTop" data-i18n-title="backToTop"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><polyline points="18 15 12 9 6 15"></polyline></svg></a>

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
    js_ver = _asset_ver(CATALOG_JS)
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
        f"    <div class=\"card-top\">{LANG_SWITCHER_HTML}</div>\n"
        "    <h1 data-i18n=\"err404Heading\">Page not found</h1>\n"
        "    <p data-i18n=\"err404Body\">The requested catalog path does not exist. Return to the FNX Labs Container Image Catalog maintained by Daniel G. Cosenza from FNX Labs.</p>\n"
        "    <a href=\"/\" data-i18n=\"err404Back\">Back to Container Catalog</a>\n"
        "  </main>\n"
        f"  <script src=\"/catalog.js?v={js_ver}\" defer></script>\n"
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
    IMAGE_METADATA.clear()
    IMAGE_METADATA.update(load_image_metadata())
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
        "categories": _as_mapping(IMAGE_METADATA.get("categories")),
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
