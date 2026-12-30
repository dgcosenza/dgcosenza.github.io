#!/usr/bin/env python3
"""Deterministic, fail-closed container registry retention & cleanup engine.

Maintainer: Daniel G. Cosenza from FNX Labs.

Enforces the FNX Labs Container Image Retention & Cleanup Policy across:
  - GitHub Container Registry (GHCR) via GitHub Packages REST API (GITHUB_TOKEN)
  - Docker Hub via Docker Hub v2 REST API (DOCKERHUB_USERNAME / DOCKERHUB_TOKEN)

Defaults to DRY-RUN mode; pass --apply to execute deletions.
Zero external dependencies (Python 3 standard library only).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any

USER_AGENT = "dgcosenza-registry-retention/1.1"
GITHUB_API = "https://api.github.com"
DOCKERHUB_API = "https://hub.docker.com/v2"
GHCR_API = "https://ghcr.io"

OCI_ACCEPT_ALL = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
OCI_INDEX_MEDIA_TYPES = frozenset(
    {
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    }
)
NEXT_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?', re.IGNORECASE)

FLOATING_RE = re.compile(
    r"^(?:latest|latest-[A-Za-z0-9._-]+|[A-Za-z0-9._-]+-latest|nightly|v?\d+(?:\.\d+)?)$"
)
DATED_RE = re.compile(r"^(?P<prefix>.+)-(?P<date>20\d{6})$")
SHA_RE = re.compile(r"^(?:(?P<track>[A-Za-z0-9._-]+)-)?sha-[0-9a-f]{7,}$")
REFERRER_RE = re.compile(r"^sha256-(?P<hex>[0-9a-f]{64})(?:\.(?:sig|att|sbom))?$")
TRACK_PREFIX_RE = re.compile(r"^v?(\d+\.\d+)")


@dataclass(frozen=True)
class RetentionPolicy:
    dated_max_age_days: int = 30
    dated_min_keep: int = 14
    sha_max_age_days: int = 14
    sha_min_keep: int = 7
    version_min_age_days: int = 30
    version_min_keep: int = 3
    untagged_max_age_days: int = 14

    @classmethod
    def from_file(cls, path: pathlib.Path | None) -> "RetentionPolicy":
        if not path or not path.is_file():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            return cls()
        if not isinstance(data, dict):
            return cls()
        rules = data.get("rules") if isinstance(data.get("rules"), dict) else {}
        dated = rules.get("daily_dated_snapshots") if isinstance(rules.get("daily_dated_snapshots"), dict) else {}
        sha = rules.get("commit_sha_tags") if isinstance(rules.get("commit_sha_tags"), dict) else {}
        ver = rules.get("upstream_version_tags") if isinstance(rules.get("upstream_version_tags"), dict) else {}
        unt = rules.get("untagged_and_orphaned_referrers") if isinstance(rules.get("untagged_and_orphaned_referrers"), dict) else {}

        def _policy_int(raw: object, default: int) -> int:
            try:
                return int(raw)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return default

        return cls(
            dated_max_age_days=_policy_int(dated.get("max_age_days", 30), 30),
            dated_min_keep=_policy_int(dated.get("min_keep_per_track", 14), 14),
            sha_max_age_days=_policy_int(sha.get("max_age_days", 14), 14),
            sha_min_keep=_policy_int(sha.get("min_keep_per_track", 7), 7),
            version_min_age_days=_policy_int(ver.get("min_age_days", 30), 30),
            version_min_keep=_policy_int(ver.get("min_keep_versions", 3), 3),
            untagged_max_age_days=_policy_int(unt.get("max_age_days", 14), 14),
        )


@dataclass
class TagEntry:
    name: str
    updated_at: dt.datetime
    digest: str = ""
    version_id: int | None = None


@dataclass
class CleanupPlan:
    registry: str
    image: str
    keep: list[str] = field(default_factory=list)
    prune: list[tuple[str, str]] = field(default_factory=list)
    skipped_reason: str = ""
    attachments_protected: int = 0
    attachments_missing: int = 0
    attachments_restored: int = 0


def parse_iso_utc(raw: str | None) -> dt.datetime:
    if not raw:
        return dt.datetime.now(dt.timezone.utc)
    cleaned = raw.strip().replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return dt.datetime.now(dt.timezone.utc)


def classify_tag(tag: str) -> tuple[str, str]:
    """Return (kind, track) for an OCI tag.

    Kinds:
      - floating : always kept (latest, series tags, nightly)
      - referrer : Cosign/OCI fallback tag (sha256-<64hex>[.sig|.att|.sbom])
      - dated    : daily date-stamped snapshot (*-YYYYMMDD)
      - sha      : commit SHA staging tag (sha-<hex> or <track>-sha-<hex>)
      - version  : upstream version tag (e.g. 35.0.4, qemu-v11.0.2, 0.74-3)
    """
    t = tag.strip()
    if REFERRER_RE.match(t):
        return "referrer", "referrer"
    if FLOATING_RE.match(t):
        return "floating", "floating"
    m_sha = SHA_RE.match(t)
    if m_sha:
        return "sha", m_sha.group("track") or "default"
    m_dated = DATED_RE.match(t)
    if m_dated:
        prefix = m_dated.group("prefix")
        tm = TRACK_PREFIX_RE.match(prefix)
        # Keep separate floors per major.minor series (e.g. mariadb 11.8 vs 12.3, mssql 16.0 vs 17.0)
        track = tm.group(1) if tm else "default"
        return "dated", track
    tm = TRACK_PREFIX_RE.match(t)
    track = tm.group(1) if tm else "default"
    return "version", track


def extract_referrer_target_digest(tag: str) -> str | None:
    m = REFERRER_RE.match(tag.strip())
    return f"sha256:{m.group('hex')}" if m else None


def effective_tag_timestamp(entry: TagEntry) -> dt.datetime:
    """Use embedded YYYYMMDD date if older/clearer for dated tags, otherwise registry timestamp."""
    m = DATED_RE.match(entry.name)
    if m:
        try:
            d = dt.datetime.strptime(m.group("date"), "%Y%m%d").replace(tzinfo=dt.timezone.utc)
            return min(entry.updated_at, d)
        except ValueError:
            pass
    return entry.updated_at


def plan_tag_retention(
    entries: list[TagEntry],
    policy: RetentionPolicy,
    now: dt.datetime | None = None,
) -> tuple[set[str], dict[str, str]]:
    """Decide which tags to keep and which to prune.

    Returns (kept_tag_names, pruned_tag_reasons).
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    kept: set[str] = set()
    pruned: dict[str, str] = {}

    grouped: dict[tuple[str, str], list[TagEntry]] = {}
    referrers: list[TagEntry] = []

    for e in entries:
        kind, track = classify_tag(e.name)
        if kind == "floating":
            kept.add(e.name)
        elif kind == "referrer":
            referrers.append(e)
        else:
            grouped.setdefault((kind, track), []).append(e)

    # First pass: evaluate dated, sha, and version groups per track
    for (kind, track), items in grouped.items():
        # For upstream version tags, only split by major.minor when multiple major tracks exist
        items_sorted = sorted(
            items,
            key=lambda x: (effective_tag_timestamp(x), x.name),
            reverse=True,
        )
        if kind == "dated":
            max_age, min_keep = policy.dated_max_age_days, policy.dated_min_keep
        elif kind == "sha":
            max_age, min_keep = policy.sha_max_age_days, policy.sha_min_keep
        else:  # version
            max_age, min_keep = policy.version_min_age_days, policy.version_min_keep

        for idx, item in enumerate(items_sorted):
            age_days = (now - effective_tag_timestamp(item)).total_seconds() / 86400.0
            if idx < min_keep or age_days < max_age:
                kept.add(item.name)
            else:
                pruned[item.name] = f"{kind} (track={track}, age={age_days:.0f}d > {max_age}d, rank={idx + 1} > {min_keep})"

    # Safety: never prune a tag whose digest is identical to any kept tag
    kept_digests = {e.digest for e in entries if e.name in kept and e.digest}
    for e in entries:
        if e.name in pruned and e.digest and e.digest in kept_digests:
            del pruned[e.name]
            kept.add(e.name)

    # Referrers (sha256-<hex>): keep if target digest is in kept_digests OR age < untagged_max_age_days
    for ref in referrers:
        target = extract_referrer_target_digest(ref.name)
        age_days = (now - ref.updated_at).total_seconds() / 86400.0
        if (target and target in kept_digests) or age_days < policy.untagged_max_age_days:
            kept.add(ref.name)
        else:
            pruned[ref.name] = f"orphaned referrer (age={age_days:.0f}d >= {policy.untagged_max_age_days}d)"

    return kept, pruned


def resolve_images_from_versions_json(versions_path: pathlib.Path, default_slug: str) -> list[str]:
    """Derive all OCI image slugs published by a *-docker repository from versions.json."""
    if not versions_path.is_file():
        return [default_slug]
    try:
        vdata = json.loads(versions_path.read_text(encoding="utf-8"))
    except Exception:
        return [default_slug]
    if not isinstance(vdata, dict):
        return [default_slug]
    image_ref = str(vdata.get("image") or f"dgcosenza/{default_slug}")
    hub_slug = image_ref.split("/", 1)[1] if "/" in image_ref else default_slug
    images = [hub_slug]
    target_digests = vdata.get("target_digests")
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
            images = derived
    return images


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


def _is_same_origin(url: str, base_url: str) -> bool:
    u = urllib.parse.urlsplit(url)
    b = urllib.parse.urlsplit(base_url)
    return (
        u.scheme.lower() == b.scheme.lower()
        and (u.hostname or "").lower() == (b.hostname or "").lower()
        and u.port == b.port
    )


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
    default_delay = float(2 * attempt)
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


def http_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: int = 30,
    attempts: int = 3,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    for attempt in range(1, max(1, attempts) + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with _HTTP_OPENER.open(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()
            if _is_retryable_http_error(exc) and attempt < attempts:
                time.sleep(_retry_delay_seconds(exc, attempt))
                continue
            return exc.code, dict(exc.headers.items()), body
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < attempts:
                time.sleep(2 * attempt)
                continue
            raise
    return 0, {}, b""


def is_index_media_type(media_type: str | None) -> bool:
    if not media_type:
        return False
    return media_type.split(";", 1)[0].strip().lower() in OCI_INDEX_MEDIA_TYPES


def fetch_ghcr_pull_token(owner: str, slug: str) -> str | None:
    """Acquire an anonymous GHCR pull bearer token once per package."""
    repo = f"{owner}/{slug}"
    tok_url = f"{GHCR_API}/token?service=ghcr.io&scope=repository:{urllib.parse.quote(repo, safe='/')}:pull"
    try:
        st, _, raw = http_request(tok_url, timeout=20, attempts=3)
        if st != 200:
            return None
        tok = json.loads(raw.decode("utf-8")).get("token")
        return str(tok) if tok else None
    except Exception:
        return None


def _extract_manifest_descriptors(manifest: dict[str, Any]) -> list[tuple[str, str]]:
    """Return list of (digest, mediaType) descriptors from an OCI index / manifest list."""
    out: list[tuple[str, str]] = []
    for sub in manifest.get("manifests") or []:
        if not isinstance(sub, dict):
            continue
        dig = sub.get("digest")
        if isinstance(dig, str) and dig.startswith("sha256:"):
            mtype = str(sub.get("mediaType") or "")
            out.append((dig, mtype))
    return out


def fetch_ghcr_manifest_descriptors(
    owner: str,
    slug: str,
    reference: str,
    reg_tok: str | None = None,
    allow_not_found: bool = False,
) -> tuple[str | None, list[tuple[str, str]]] | None:
    """Fetch a GHCR manifest/index by digest or tag.

    Returns (docker_content_digest, [(child_digest, media_type), ...]).
    Returns (None, []) when allow_not_found=True and registry responds HTTP 404.
    Returns None on any unexpected HTTP status or network/parse error (fail-closed).
    """
    tok = reg_tok or fetch_ghcr_pull_token(owner, slug)
    if not tok:
        return None
    repo = f"{owner}/{slug}"
    try:
        st, hdrs, mraw = http_request(
            f"{GHCR_API}/v2/{repo}/manifests/{reference}",
            headers={"Authorization": f"Bearer {tok}", "Accept": OCI_ACCEPT_ALL},
            timeout=20,
            attempts=3,
        )
        if st == 404 and allow_not_found:
            return None, []
        if st != 200:
            return None
        hdrs_lower = {k.lower(): v for k, v in hdrs.items()}
        dcd = hdrs_lower.get("docker-content-digest")
        if not (isinstance(dcd, str) and dcd.startswith("sha256:")):
            dcd = reference if reference.startswith("sha256:") else None
        manifest = json.loads(mraw.decode("utf-8"))
        return dcd, _extract_manifest_descriptors(manifest)
    except Exception:
        return None


def fetch_ghcr_child_digests(owner: str, slug: str, digest: str, reg_tok: str | None = None) -> set[str] | None:
    """Return child manifest digests referenced by a GHCR OCI index (None on error)."""
    res = fetch_ghcr_manifest_descriptors(owner, slug, digest, reg_tok=reg_tok, allow_not_found=False)
    if res is None:
        return None
    _, descriptors = res
    return {dig for dig, _ in descriptors}


def fetch_ghcr_native_referrers(
    owner: str,
    slug: str,
    digest: str,
    reg_tok: str | None = None,
) -> list[tuple[str, str]] | None:
    """Query native OCI 1.1 /v2/<repo>/referrers/<digest> endpoint (with Link pagination).

    Returns [] when the registry does not support native referrers (HTTP 404/405/501).
    Returns None on auth/5xx/network errors so callers fail closed.
    """
    tok = reg_tok or fetch_ghcr_pull_token(owner, slug)
    if not tok:
        return None
    repo = f"{owner}/{slug}"
    url: str | None = f"{GHCR_API}/v2/{repo}/referrers/{digest}"
    headers = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/vnd.oci.image.index.v1+json",
    }
    collected: list[tuple[str, str]] = []
    seen_urls: set[str] = set()
    try:
        for _ in range(50):
            if not url or url in seen_urls:
                break
            seen_urls.add(url)
            st, hdrs, raw = http_request(url, headers=headers, timeout=20, attempts=3)
            if st in (404, 405, 501):
                return collected
            if st != 200:
                return None
            doc = json.loads(raw.decode("utf-8"))
            collected.extend(_extract_manifest_descriptors(doc))
            hdrs_lower = {k.lower(): v for k, v in hdrs.items()}
            link_hdr = hdrs_lower.get("link") or ""
            m_next = NEXT_LINK_RE.search(link_hdr)
            if m_next:
                candidate = urllib.parse.urljoin(f"{GHCR_API}/", m_next.group(1))
                if not _is_same_origin(candidate, GHCR_API):
                    return None
                url = candidate
            else:
                url = None
        return collected
    except Exception:
        return None


def fetch_ghcr_fallback_referrers(
    owner: str,
    slug: str,
    subject_digest: str,
    reg_tok: str | None = None,
) -> tuple[str | None, list[tuple[str, str]]] | None:
    """Query OCI 1.1 fallback referrer tag sha256-<hex> directly on GHCR.

    Returns (fallback_index_digest, [(bundle_digest, media_type), ...]).
    Returns (None, []) when no fallback tag exists (HTTP 404).
    Returns None on any unexpected HTTP status or network error (fail-closed).
    """
    if not subject_digest.startswith("sha256:"):
        return None, []
    fb_tag = f"sha256-{subject_digest.split(':', 1)[1]}"
    return fetch_ghcr_manifest_descriptors(owner, slug, fb_tag, reg_tok=reg_tok, allow_not_found=True)


def ghcr_manifest_exists(
    owner: str,
    slug: str,
    digest: str,
    reg_tok: str | None = None,
) -> bool | None:
    """Check whether a digest currently resolves on GHCR via HEAD."""
    tok = reg_tok or fetch_ghcr_pull_token(owner, slug)
    if not tok:
        return None
    repo = f"{owner}/{slug}"
    try:
        st, _, _ = http_request(
            f"{GHCR_API}/v2/{repo}/manifests/{digest}",
            method="HEAD",
            headers={"Authorization": f"Bearer {tok}", "Accept": OCI_ACCEPT_ALL},
            timeout=20,
            attempts=3,
        )
        if st == 200:
            return True
        if st == 404:
            return False
        return None
    except Exception:
        return None


def list_ghcr_package_versions(
    owner: str,
    slug: str,
    gh_headers: dict[str, str],
    state: str = "active",
) -> tuple[list[dict[str, Any]] | None, int, str]:
    """List all GHCR package versions for a user-owned container package."""
    versions: list[dict[str, Any]] = []
    page = 1
    pkg_enc = urllib.parse.quote(slug, safe="")
    state_q = f"&state={urllib.parse.quote(state, safe='')}" if state != "active" else ""
    while True:
        url = f"{GITHUB_API}/users/{owner}/packages/container/{pkg_enc}/versions?per_page=100&page={page}{state_q}"
        st, _, body = http_request(url, headers=gh_headers, attempts=3)
        if st != 200:
            msg = body.decode("utf-8", errors="ignore")[:180]
            return None, st, msg
        chunk = json.loads(body.decode("utf-8"))
        if not isinstance(chunk, list) or not chunk:
            break
        versions.extend(chunk)
        if len(chunk) < 100:
            break
        page += 1
    return versions, 200, ""


def restore_missing_ghcr_attachments(
    owner: str,
    slug: str,
    gh_headers: dict[str, str],
    reg_tok: str | None,
    active_digests: set[str],
    attachment_digests: set[str],
    apply: bool,
) -> tuple[int, int, list[str]]:
    """Audit attachment digests referenced by active retained images and optionally restore 404 ones.

    Returns (missing_count, restored_count, restored_digests).
    """
    missing: list[str] = []
    for dig in sorted(attachment_digests):
        if dig not in active_digests:
            missing.append(dig)
            continue
        exists = ghcr_manifest_exists(owner, slug, dig, reg_tok=reg_tok)
        if exists is False:
            missing.append(dig)

    if not missing:
        return 0, 0, []

    print(
        f"  [GHCR] {owner}/{slug}: detected {len(missing)} missing OCI attachment(s) referenced by retained images.",
        flush=True,
    )
    deleted_versions, st, err_msg = list_ghcr_package_versions(owner, slug, gh_headers, state="deleted")
    if deleted_versions is None:
        print(
            f"  [GHCR] warning listing deleted versions for {owner}/{slug}: HTTP {st} {err_msg}",
            flush=True,
        )
        return len(missing), 0, []

    deleted_by_digest: dict[str, dict[str, Any]] = {}
    for dv in deleted_versions:
        dname = str(dv.get("name") or "")
        if dname.startswith("sha256:") and dname not in deleted_by_digest:
            deleted_by_digest[dname] = dv

    pkg_enc = urllib.parse.quote(slug, safe="")
    restored = 0
    restored_digests: list[str] = []
    for dig in missing:
        dv = deleted_by_digest.get(dig)
        if not dv:
            print(f"  [GHCR] missing attachment NOT in deleted inventory: {dig}", flush=True)
            continue
        vid = int(dv["id"])
        del_at = dv.get("deleted_at") or dv.get("updated_at") or ""
        if not apply:
            print(f"  [GHCR] [DRY-RUN] would restore deleted v{vid} {dig} (deleted_at={del_at})", flush=True)
            continue
        restore_url = f"{GITHUB_API}/users/{owner}/packages/container/{pkg_enc}/versions/{vid}/restore"
        rst, _, rbody = http_request(restore_url, method="POST", headers=gh_headers, data=b"", attempts=3)
        if rst in (200, 201, 204):
            restored += 1
            restored_digests.append(dig)
            verified = False
            for attempt in range(3):
                if ghcr_manifest_exists(owner, slug, dig, reg_tok=reg_tok) is True:
                    verified = True
                    break
                if attempt < 2:
                    time.sleep(2)
            vlabel = "HTTP 200 verified" if verified else "restore accepted (cache propagating)"
            print(f"  [GHCR] restored v{vid} {dig} ({vlabel})", flush=True)
        else:
            rmsg = rbody.decode("utf-8", errors="ignore")[:180]
            print(f"  [GHCR] warning restoring v{vid} {dig}: HTTP {rst} {rmsg}", flush=True)

    return len(missing), restored, restored_digests


def cleanup_ghcr(
    owner: str,
    slug: str,
    token: str,
    policy: RetentionPolicy,
    apply: bool,
    now: dt.datetime,
    restore_missing_attachments: bool = False,
    restore_only: bool = False,
) -> tuple[CleanupPlan, int]:
    """Plan (and optionally apply) retention cleanup for one GHCR container package."""
    plan = CleanupPlan(registry="GHCR", image=f"ghcr.io/{owner}/{slug}")
    gh_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    versions, st, _ = list_ghcr_package_versions(owner, slug, gh_headers, state="active")
    if versions is None:
        if st == 404:
            plan.skipped_reason = "package not found on GHCR"
        elif st in (401, 403):
            plan.skipped_reason = f"GHCR API HTTP {st} (missing packages permission)"
        else:
            plan.skipped_reason = f"GHCR list versions HTTP {st}"
        return plan, 0

    pkg_enc = urllib.parse.quote(slug, safe="")

    # Build tag entries for non-referrer tags and index referrer-tagged versions by target digest
    tag_entries: list[TagEntry] = []
    version_by_id: dict[int, dict[str, Any]] = {}
    active_digests: set[str] = set()
    referrer_versions_by_target: dict[str, list[dict[str, Any]]] = {}
    recent_referrer_versions: list[dict[str, Any]] = []
    for v in versions:
        vid = int(v["id"])
        version_by_id[vid] = v
        tags = list(((v.get("metadata") or {}).get("container") or {}).get("tags") or [])
        updated = parse_iso_utc(v.get("updated_at") or v.get("created_at"))
        age_days = (now - updated).total_seconds() / 86400.0
        digest = str(v.get("name") or "")
        if digest.startswith("sha256:"):
            active_digests.add(digest)
        has_ref_tag = False
        for t in tags:
            if REFERRER_RE.match(t):
                has_ref_tag = True
                tgt = extract_referrer_target_digest(t)
                if tgt:
                    referrer_versions_by_target.setdefault(tgt, []).append(v)
            else:
                tag_entries.append(TagEntry(name=t, updated_at=updated, digest=digest, version_id=vid))
        if has_ref_tag and age_days < policy.untagged_max_age_days:
            recent_referrer_versions.append(v)

    kept_tags, pruned_tags = plan_tag_retention(tag_entries, policy, now=now)

    # Identify kept package versions (any version carrying at least one kept tag)
    protected_digests: set[str] = set()
    kept_vids: set[int] = set()
    for v in versions:
        vid = int(v["id"])
        tags = list(((v.get("metadata") or {}).get("container") or {}).get("tags") or [])
        non_ref_tags = [t for t in tags if not REFERRER_RE.match(t)]
        if non_ref_tags and any(t in kept_tags for t in non_ref_tags):
            kept_vids.add(vid)
            dig = str(v.get("name") or "")
            if dig.startswith("sha256:"):
                protected_digests.add(dig)
            plan.keep.append(f"v{vid} ({', '.join(sorted(non_ref_tags))})")

    # Recursively expand protected_digests across:
    #   1) multi-arch image index children (amd64, arm64, BuildKit inline attestations)
    #   2) native OCI 1.1 Referrers API (/v2/<repo>/referrers/<digest>)
    #   3) OCI 1.1 fallback referrer tag indexes (sha256-<hex>) & legacy Cosign tags (.sig/.att/.sbom)
    #   4) children of any nested referrer/attachment OCI indexes (fail-closed!)
    child_lookup_failed = False
    reg_tok = fetch_ghcr_pull_token(owner, slug)
    if reg_tok is None:
        child_lookup_failed = True

    attachment_digests: set[str] = set()
    expanded_subjects: set[str] = set()
    expanded_attachment_indexes: set[str] = set()
    subject_queue: deque[str] = deque(sorted(protected_digests))
    attachment_index_queue: deque[str] = deque()

    def _record_attachment_descriptors(descriptors: list[tuple[str, str]]) -> None:
        for cdig, mtype in descriptors:
            protected_digests.add(cdig)
            attachment_digests.add(cdig)
            if is_index_media_type(mtype) and cdig not in expanded_attachment_indexes:
                attachment_index_queue.append(cdig)

    if reg_tok is not None:
        while subject_queue or attachment_index_queue:
            while subject_queue:
                dig = subject_queue.popleft()
                if dig in expanded_subjects:
                    continue
                expanded_subjects.add(dig)

                # 1) Expand child manifests of this retained image index / manifest
                children = fetch_ghcr_child_digests(owner, slug, dig, reg_tok=reg_tok)
                if children is None:
                    child_lookup_failed = True
                else:
                    for cdig in sorted(children):
                        if cdig not in protected_digests:
                            protected_digests.add(cdig)
                        if cdig not in expanded_subjects:
                            subject_queue.append(cdig)

                # 2) Expand native OCI 1.1 /referrers/<digest>
                native_refs = fetch_ghcr_native_referrers(owner, slug, dig, reg_tok=reg_tok)
                if native_refs is None:
                    child_lookup_failed = True
                else:
                    _record_attachment_descriptors(native_refs)

                # 3) Expand all GHCR package versions with referrer tags pointing to dig
                exact_fallback_tag = f"sha256-{dig.split(':', 1)[1]}" if dig.startswith("sha256:") else ""
                saw_exact_fallback = False
                for rv in referrer_versions_by_target.get(dig, []):
                    rv_dig = str(rv.get("name") or "")
                    rv_tags = list(((rv.get("metadata") or {}).get("container") or {}).get("tags") or [])
                    if exact_fallback_tag and exact_fallback_tag in rv_tags:
                        saw_exact_fallback = True
                    if rv_dig.startswith("sha256:"):
                        protected_digests.add(rv_dig)
                        if rv_dig not in expanded_attachment_indexes:
                            attachment_index_queue.append(rv_dig)

                # 4) Belt-and-suspenders: probe direct OCI 1.1 fallback tag sha256-<hex> on GHCR
                if exact_fallback_tag and not saw_exact_fallback:
                    fb_res = fetch_ghcr_fallback_referrers(owner, slug, dig, reg_tok=reg_tok)
                    if fb_res is None:
                        child_lookup_failed = True
                    else:
                        fb_idx_dig, fb_descs = fb_res
                        if fb_idx_dig:
                            protected_digests.add(fb_idx_dig)
                            expanded_attachment_indexes.add(fb_idx_dig)
                        _record_attachment_descriptors(fb_descs)

            while attachment_index_queue:
                adig = attachment_index_queue.popleft()
                if adig in expanded_attachment_indexes:
                    continue
                expanded_attachment_indexes.add(adig)
                ares = fetch_ghcr_manifest_descriptors(owner, slug, adig, reg_tok=reg_tok, allow_not_found=False)
                if ares is None:
                    child_lookup_failed = True
                else:
                    _, adescs = ares
                    _record_attachment_descriptors(adescs)

        # Also protect children of recent (< untagged_max_age_days) referrer-tagged versions that will be kept
        for rv in recent_referrer_versions:
            rv_dig = str(rv.get("name") or "")
            if rv_dig.startswith("sha256:") and rv_dig not in expanded_attachment_indexes:
                expanded_attachment_indexes.add(rv_dig)
                ares = fetch_ghcr_manifest_descriptors(owner, slug, rv_dig, reg_tok=reg_tok, allow_not_found=False)
                if ares is None:
                    child_lookup_failed = True
                else:
                    _, adescs = ares
                    for cdig, _ in adescs:
                        protected_digests.add(cdig)

    plan.attachments_protected = len(attachment_digests)

    if restore_missing_attachments and attachment_digests:
        miss_n, rest_n, rest_digs = restore_missing_ghcr_attachments(
            owner,
            slug,
            gh_headers,
            reg_tok,
            active_digests,
            attachment_digests,
            apply=apply,
        )
        plan.attachments_missing = miss_n
        plan.attachments_restored = rest_n
        active_digests.update(rest_digs)

    if restore_only:
        return plan, 0

    # Decide which package versions to delete
    delete_vids: list[tuple[int, str, str]] = []
    for v in versions:
        vid = int(v["id"])
        if vid in kept_vids:
            continue
        tags = list(((v.get("metadata") or {}).get("container") or {}).get("tags") or [])
        dig = str(v.get("name") or "")
        updated = parse_iso_utc(v.get("updated_at") or v.get("created_at"))
        age_days = (now - updated).total_seconds() / 86400.0

        # Protect any version whose digest is referenced by a retained index or retained OCI attachment
        if dig in protected_digests:
            kind_lbl = "attachment/bundle" if dig in attachment_digests else "child/shared digest"
            plan.keep.append(f"v{vid} ({kind_lbl} {dig[:19]})")
            continue

        non_ref_tags = [t for t in tags if not REFERRER_RE.match(t)]
        ref_tags = [t for t in tags if REFERRER_RE.match(t)]

        if non_ref_tags:
            reasons = [pruned_tags.get(t, "expired") for t in non_ref_tags]
            delete_vids.append((vid, ", ".join(sorted(non_ref_tags)), "; ".join(sorted(set(reasons)))))
        elif ref_tags:
            if child_lookup_failed:
                plan.keep.append(f"v{vid} (fail-closed referrer {ref_tags[0][:24]})")
                continue
            targets = [extract_referrer_target_digest(t) for t in ref_tags]
            if any(tgt and tgt in protected_digests for tgt in targets) or age_days < policy.untagged_max_age_days:
                plan.keep.append(f"v{vid} (active referrer {ref_tags[0][:24]})")
            else:
                delete_vids.append(
                    (vid, ref_tags[0][:28], f"orphaned referrer (age={age_days:.0f}d >= {policy.untagged_max_age_days}d)")
                )
        else:
            # Untagged layer / manifest
            if child_lookup_failed:
                plan.keep.append(f"v{vid} (fail-closed untagged {dig[:19]})")
                continue
            if age_days >= policy.untagged_max_age_days:
                delete_vids.append(
                    (vid, f"untagged {dig[:19]}", f"unreferenced manifest (age={age_days:.0f}d >= {policy.untagged_max_age_days}d)")
                )
            else:
                plan.keep.append(f"v{vid} (recent untagged {dig[:19]}, age={age_days:.0f}d)")

    deleted = 0
    for vid, label, reason in delete_vids:
        plan.prune.append((label, reason))
        if apply:
            del_url = f"{GITHUB_API}/users/{owner}/packages/container/{pkg_enc}/versions/{vid}"
            st, _, body = http_request(del_url, method="DELETE", headers=gh_headers, attempts=3)
            if st == 204:
                deleted += 1
            elif st in (400, 403, 404):
                # 400/403 occurs on public versions with >5,000 downloads (GitHub protection)
                msg = body.decode("utf-8", errors="ignore")[:140]
                print(f"  [GHCR] skipped v{vid} ({label}): HTTP {st} {msg}", flush=True)
            else:
                print(f"  [GHCR] warning deleting v{vid} ({label}): HTTP {st}", flush=True)

    return plan, deleted


def dockerhub_login(username: str, token: str) -> str | None:
    payload = json.dumps({"username": username, "password": token}).encode("utf-8")
    st, _, body = http_request(
        f"{DOCKERHUB_API}/users/login/",
        method="POST",
        headers={"Content-Type": "application/json"},
        data=payload,
        attempts=3,
    )
    if st != 200:
        return None
    return json.loads(body.decode("utf-8")).get("token")


def cleanup_dockerhub(
    owner: str,
    slug: str,
    jwt_token: str,
    policy: RetentionPolicy,
    apply: bool,
    now: dt.datetime,
) -> tuple[CleanupPlan, int, bool]:
    """Plan (and optionally apply) retention cleanup for one Docker Hub repository.

    Returns (plan, deleted_count, token_lacks_delete_scope).
    """
    plan = CleanupPlan(registry="Docker Hub", image=f"docker.io/{owner}/{slug}")
    dh_headers = {"Authorization": f"JWT {jwt_token}"}

    entries: list[TagEntry] = []
    next_url: str | None = f"{DOCKERHUB_API}/repositories/{owner}/{slug}/tags?page_size=100"
    while next_url:
        st, _, body = http_request(next_url, headers=dh_headers, attempts=3)
        if st == 404:
            plan.skipped_reason = "repository not found on Docker Hub"
            return plan, 0, False
        if st != 200:
            plan.skipped_reason = f"Docker Hub list tags HTTP {st}"
            return plan, 0, False
        data = json.loads(body.decode("utf-8"))
        for item in data.get("results") or []:
            tname = str(item.get("name") or "")
            if not tname:
                continue
            updated = parse_iso_utc(item.get("tag_last_pushed") or item.get("last_updated"))
            digest = str(item.get("digest") or "")
            entries.append(TagEntry(name=tname, updated_at=updated, digest=digest))
        raw_next = data.get("next")
        if raw_next:
            if not isinstance(raw_next, str) or not _is_same_origin(raw_next, DOCKERHUB_API):
                plan.skipped_reason = "Docker Hub returned cross-origin pagination URL"
                return plan, 0, False
            next_url = raw_next
        else:
            next_url = None

    kept, pruned = plan_tag_retention(entries, policy, now=now)
    plan.keep.extend(sorted(kept))

    deleted = 0
    lacks_delete = False
    for tag, reason in sorted(pruned.items()):
        plan.prune.append((tag, reason))
        if apply and not lacks_delete:
            tag_enc = urllib.parse.quote(tag, safe="")
            del_url = f"{DOCKERHUB_API}/repositories/{owner}/{slug}/tags/{tag_enc}/"
            st, _, body = http_request(del_url, method="DELETE", headers=dh_headers, attempts=3)
            if st in (200, 204):
                deleted += 1
            elif st in (401, 403):
                lacks_delete = True
                plan.skipped_reason = "Docker Hub token lacks Delete scope (Read & Write only)"
                print(
                    f"  [Docker Hub] HTTP {st} on delete for {owner}/{slug}:{tag} - "
                    "token lacks Delete scope; skipping remaining Hub deletions cleanly.",
                    flush=True,
                )
            elif st != 404:
                print(f"  [Docker Hub] warning deleting {owner}/{slug}:{tag}: HTTP {st}", flush=True)

    return plan, deleted, lacks_delete


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FNX Labs container registry retention & cleanup")
    parser.add_argument("--owner", default="dgcosenza")
    parser.add_argument("--images", action="append", default=[], help="Comma-separated or repeatable OCI image slugs")
    parser.add_argument("--versions-json", default="", help="Path to repo versions.json to auto-discover image slugs")
    parser.add_argument("--repo-name", default="", help="Fallback repo name (e.g. nextcloud-docker)")
    parser.add_argument("--policy", default="", help="Path to retention-policy.json")
    parser.add_argument("--registries", default="ghcr,dockerhub", help="Comma-separated: ghcr,dockerhub")
    parser.add_argument("--apply", action="store_true", help="Execute deletions/restorations (default is dry-run)")
    parser.add_argument(
        "--restore-missing-attachments",
        action="store_true",
        help="Audit active GHCR OCI referrers/fallback tags and restore any missing deleted bundle versions",
    )
    parser.add_argument(
        "--restore-only",
        action="store_true",
        help="Only audit/restore missing GHCR OCI attachments without pruning any tags or versions",
    )
    args = parser.parse_args(argv)

    policy_path = pathlib.Path(args.policy) if args.policy else None
    policy = RetentionPolicy.from_file(policy_path)
    now = dt.datetime.now(dt.timezone.utc)

    slugs: list[str] = []
    for raw in args.images:
        for part in raw.split(","):
            s = part.strip()
            if s and s not in slugs:
                slugs.append(s)

    if not slugs:
        default_slug = args.repo_name.removesuffix("-docker") if args.repo_name else ""
        if args.versions_json:
            slugs = resolve_images_from_versions_json(pathlib.Path(args.versions_json), default_slug)
        elif default_slug:
            slugs = [default_slug]

    if not slugs:
        print("ERROR: no target image slugs resolved.", file=sys.stderr)
        return 2

    regs = {r.strip().lower() for r in args.registries.split(",") if r.strip()}
    if args.restore_only:
        args.restore_missing_attachments = True
    mode_label = "RESTORE-APPLY" if (args.restore_only and args.apply) else (
        "RESTORE-DRY-RUN" if args.restore_only else ("APPLY" if args.apply else "DRY-RUN")
    )
    print(
        f"==> Registry Retention Cleanup [{mode_label}] owner={args.owner} images={slugs} "
        f"(dated>{policy.dated_max_age_days}d/min={policy.dated_min_keep}, "
        f"sha>{policy.sha_max_age_days}d/min={policy.sha_min_keep}, "
        f"versions>{policy.version_min_age_days}d/min={policy.version_min_keep}, "
        f"untagged>{policy.untagged_max_age_days}d)",
        flush=True,
    )

    summary_rows: list[str] = []

    if "ghcr" in regs:
        gh_tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        if not gh_tok:
            print("Skipping GHCR: GH_TOKEN/GITHUB_TOKEN not set.", flush=True)
        else:
            for slug in slugs:
                plan, deleted = cleanup_ghcr(
                    args.owner,
                    slug,
                    gh_tok,
                    policy,
                    args.apply,
                    now,
                    restore_missing_attachments=args.restore_missing_attachments,
                    restore_only=args.restore_only,
                )
                note = f" ({plan.skipped_reason})" if plan.skipped_reason else ""
                att_info = f" attachments={plan.attachments_protected}"
                if args.restore_missing_attachments:
                    att_info += f" missing={plan.attachments_missing} restored={plan.attachments_restored}"
                print(
                    f"[GHCR] {plan.image}: keep={len(plan.keep)} candidates={len(plan.prune)} "
                    f"deleted={deleted}{att_info}{note}",
                    flush=True,
                )
                for lbl, rsn in plan.prune[:15]:
                    print(f"  - prune: {lbl} [{rsn}]", flush=True)
                if len(plan.prune) > 15:
                    print(f"  (and {len(plan.prune) - 15} more)", flush=True)
                status_col = plan.skipped_reason or mode_label
                if args.restore_missing_attachments and plan.attachments_missing:
                    status_col += f" (restored {plan.attachments_restored}/{plan.attachments_missing} attachments)"
                summary_rows.append(
                    f"| GHCR | `{args.owner}/{slug}` | {len(plan.keep)} | {len(plan.prune)} | {deleted} | {status_col} |"
                )

    if "dockerhub" in regs and not args.restore_only:
        dh_user = os.environ.get("DOCKERHUB_USERNAME") or ""
        dh_tok = os.environ.get("DOCKERHUB_TOKEN") or ""
        if not (dh_user and dh_tok):
            print("Skipping Docker Hub: DOCKERHUB_USERNAME/DOCKERHUB_TOKEN not set.", flush=True)
        else:
            jwt = dockerhub_login(dh_user, dh_tok)
            if not jwt:
                print("WARNING: Docker Hub authentication failed; skipping Hub cleanup.", flush=True)
            else:
                lacks_delete_global = False
                for slug in slugs:
                    plan, deleted, lacks_del = cleanup_dockerhub(
                        args.owner, slug, jwt, policy, args.apply and not lacks_delete_global, now
                    )
                    if lacks_del:
                        lacks_delete_global = True
                    note = f" ({plan.skipped_reason})" if plan.skipped_reason else ""
                    print(
                        f"[Docker Hub] {plan.image}: keep={len(plan.keep)} candidates={len(plan.prune)} "
                        f"deleted={deleted}{note}",
                        flush=True,
                    )
                    for lbl, rsn in plan.prune[:15]:
                        print(f"  - prune: {lbl} [{rsn}]", flush=True)
                    if len(plan.prune) > 15:
                        print(f"  (and {len(plan.prune) - 15} more)", flush=True)
                    summary_rows.append(
                        f"| Docker Hub | `{args.owner}/{slug}` | {len(plan.keep)} | {len(plan.prune)} | {deleted} | {plan.skipped_reason or mode_label} |"
                    )

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary and summary_rows:
        lines = [
            f"## Registry Retention Cleanup ({mode_label})",
            "",
            "| Registry | Image | Kept | Prune Candidates | Deleted | Status |",
            "| :--- | :--- | ---: | ---: | ---: | :--- |",
            *summary_rows,
            "",
        ]
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
