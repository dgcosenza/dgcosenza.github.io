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
from dataclasses import dataclass, field
from typing import Any

USER_AGENT = "dgcosenza-registry-retention/1.0"
GITHUB_API = "https://api.github.com"
DOCKERHUB_API = "https://hub.docker.com/v2"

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
        data = json.loads(path.read_text(encoding="utf-8"))
        rules = data.get("rules") or {}
        dated = rules.get("daily_dated_snapshots") or {}
        sha = rules.get("commit_sha_tags") or {}
        ver = rules.get("upstream_version_tags") or {}
        unt = rules.get("untagged_and_orphaned_referrers") or {}
        return cls(
            dated_max_age_days=int(dated.get("max_age_days", 30)),
            dated_min_keep=int(dated.get("min_keep_per_track", 14)),
            sha_max_age_days=int(sha.get("max_age_days", 14)),
            sha_min_keep=int(sha.get("min_keep_per_track", 7)),
            version_min_age_days=int(ver.get("min_age_days", 30)),
            version_min_keep=int(ver.get("min_keep_versions", 3)),
            untagged_max_age_days=int(unt.get("max_age_days", 14)),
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
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read()
            if exc.code in (429, 500, 502, 503, 504) and attempt < attempts:
                time.sleep(2 * attempt)
                continue
            return exc.code, dict(exc.headers.items()), body
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt < attempts:
                time.sleep(2 * attempt)
                continue
            raise
    return 0, {}, b""


def fetch_ghcr_child_digests(owner: str, slug: str, digest: str) -> set[str] | None:
    """Return child manifest digests referenced by a GHCR OCI index (None on network error)."""
    repo = f"{owner}/{slug}"
    tok_url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{urllib.parse.quote(repo, safe='/')}:pull"
    try:
        st, _, raw = http_request(tok_url, timeout=20, attempts=3)
        if st != 200:
            return None
        reg_tok = json.loads(raw.decode("utf-8")).get("token")
        if not reg_tok:
            return None
        accept = ", ".join(
            [
                "application/vnd.oci.image.index.v1+json",
                "application/vnd.docker.distribution.manifest.list.v2+json",
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.docker.distribution.manifest.v2+json",
            ]
        )
        st, _, mraw = http_request(
            f"https://ghcr.io/v2/{repo}/manifests/{digest}",
            headers={"Authorization": f"Bearer {reg_tok}", "Accept": accept},
            timeout=20,
            attempts=3,
        )
        if st != 200:
            return None
        manifest = json.loads(mraw.decode("utf-8"))
        children: set[str] = set()
        for sub in manifest.get("manifests") or []:
            dig = sub.get("digest")
            if isinstance(dig, str) and dig.startswith("sha256:"):
                children.add(dig)
        return children
    except Exception:
        return None


def cleanup_ghcr(
    owner: str,
    slug: str,
    token: str,
    policy: RetentionPolicy,
    apply: bool,
    now: dt.datetime,
) -> tuple[CleanupPlan, int]:
    """Plan (and optionally apply) retention cleanup for one GHCR container package."""
    plan = CleanupPlan(registry="GHCR", image=f"ghcr.io/{owner}/{slug}")
    gh_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    versions: list[dict[str, Any]] = []
    page = 1
    pkg_enc = urllib.parse.quote(slug, safe="")
    while True:
        url = f"{GITHUB_API}/users/{owner}/packages/container/{pkg_enc}/versions?per_page=100&page={page}"
        st, _, body = http_request(url, headers=gh_headers, attempts=3)
        if st == 404:
            plan.skipped_reason = "package not found on GHCR"
            return plan, 0
        if st in (401, 403):
            plan.skipped_reason = f"GHCR API HTTP {st} (missing packages permission)"
            return plan, 0
        if st != 200:
            plan.skipped_reason = f"GHCR list versions HTTP {st}"
            return plan, 0
        chunk = json.loads(body.decode("utf-8"))
        if not isinstance(chunk, list) or not chunk:
            break
        versions.extend(chunk)
        if len(chunk) < 100:
            break
        page += 1

    # Build tag entries for non-referrer tags across all package versions
    tag_entries: list[TagEntry] = []
    version_by_id: dict[int, dict[str, Any]] = {}
    for v in versions:
        vid = int(v["id"])
        version_by_id[vid] = v
        tags = list(((v.get("metadata") or {}).get("container") or {}).get("tags") or [])
        updated = parse_iso_utc(v.get("updated_at") or v.get("created_at"))
        digest = str(v.get("name") or "")
        for t in tags:
            if not REFERRER_RE.match(t):
                tag_entries.append(TagEntry(name=t, updated_at=updated, digest=digest, version_id=vid))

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

    # Expand protected_digests with live multi-arch child manifests (fail-closed!)
    child_lookup_failed = False
    for dig in sorted(protected_digests):
        children = fetch_ghcr_child_digests(owner, slug, dig)
        if children is None:
            child_lookup_failed = True
        else:
            protected_digests.update(children)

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

        # Protect any version whose digest is referenced by a retained index
        if dig in protected_digests:
            plan.keep.append(f"v{vid} (child/shared digest {dig[:19]})")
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
        next_url = data.get("next")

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
                    f"  [Docker Hub] HTTP {st} on delete for {owner}/{slug}:{tag} — "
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
    parser.add_argument("--apply", action="store_true", help="Execute deletions (default is dry-run)")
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
    mode_label = "APPLY" if args.apply else "DRY-RUN"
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
                plan, deleted = cleanup_ghcr(args.owner, slug, gh_tok, policy, args.apply, now)
                note = f" ({plan.skipped_reason})" if plan.skipped_reason else ""
                print(
                    f"[GHCR] {plan.image}: keep={len(plan.keep)} candidates={len(plan.prune)} "
                    f"deleted={deleted}{note}",
                    flush=True,
                )
                for lbl, rsn in plan.prune[:15]:
                    print(f"  - prune: {lbl} [{rsn}]", flush=True)
                if len(plan.prune) > 15:
                    print(f"  ... and {len(plan.prune) - 15} more", flush=True)
                summary_rows.append(
                    f"| GHCR | `{args.owner}/{slug}` | {len(plan.keep)} | {len(plan.prune)} | {deleted} | {plan.skipped_reason or mode_label} |"
                )

    if "dockerhub" in regs:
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
                        print(f"  ... and {len(plan.prune) - 15} more", flush=True)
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
