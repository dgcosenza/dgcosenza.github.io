#!/usr/bin/env python3
"""Sync categorized container purpose catalog README and project description to GitLab Container Registry."""
from __future__ import annotations

import json
import os
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

USER_AGENT = "dgcosenza-gitlab-docs-sync/1.0"
META_PATH = pathlib.Path(__file__).resolve().parents[1] / "image-catalog-metadata.json"
CATALOG_URL = "https://catalog.fnxlabs.net.ar/catalog.json"


def _http_json(
    url: str,
    method: str = "GET",
    token: str | None = None,
    payload: dict[str, Any] | None = None,
    timeout: int = 30,
) -> tuple[int, Any]:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        headers["PRIVATE-TOKEN"] = token
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, body


def render_gitlab_readme(meta: dict[str, Any], catalog: dict[str, Any] | None = None) -> str:
    categories = meta.get("categories") or {}
    images_meta = meta.get("images") or {}
    live_by_slug: dict[str, dict[str, Any]] = {}
    if isinstance(catalog, dict):
        for item in catalog.get("images") or []:
            if isinstance(item, dict) and item.get("name"):
                live_by_slug[str(item["name"])] = item

    total_repos = len(images_meta)
    total_images = sum(
        len(entry.get("components") or {}) or 1
        for entry in images_meta.values()
        if isinstance(entry, dict)
    )

    lines: list[str] = [
        "# FNX Labs Hardened Container Registry Mirror",
        "",
        (
            f"Bit-for-bit identical multi-arch mirror of **{total_repos} repositories ({total_images} container images)** "
            "built daily on **Debian 13 (`trixie-slim`)** with **0 fixable CVEs of any severity**, keyless **Cosign OIDC** "
            "signatures, **SPDX/CycloneDX SBOMs**, and **SLSA Build Level 3** provenance, maintained by **Daniel G. Cosenza from FNX Labs**."
        ),
        "",
        "- **Interactive Bilingual Catalog (EN | ES):** [catalog.fnxlabs.net.ar](https://catalog.fnxlabs.net.ar/)",
        "- **GitLab Container Registry:** [Container Registry](https://gitlab.com/dgcosenza/containers/container_registry)",
        "- **Docker Hub:** [hub.docker.com/u/dgcosenza](https://hub.docker.com/u/dgcosenza)",
        "- **GitHub Container Registry (GHCR):** [github.com/dgcosenza?tab=packages](https://github.com/dgcosenza?tab=packages)",
        "- **Retention Policy:** [RETENTION.md](https://github.com/dgcosenza/dgcosenza.github.io/blob/main/RETENTION.md)",
        "",
        "## Quick Pull",
        "",
        "```bash",
        "docker pull registry.gitlab.com/dgcosenza/containers/<image>:latest",
        "```",
        "",
        "All published digests match Docker Hub (`dgcosenza/<image>`) and GHCR (`ghcr.io/dgcosenza/<image>`) bit-for-bit.",
        "",
        "## Image Directory (What Each Image Is For)",
        "",
    ]

    for cat_key, cat_labels in categories.items():
        cat_name = cat_labels.get("en") or cat_key
        slugs = sorted(
            slug
            for slug, entry in images_meta.items()
            if isinstance(entry, dict) and entry.get("category") == cat_key
        )
        if not slugs:
            continue
        lines.append(f"### {cat_name}")
        lines.append("")
        lines.append("| Image | What It Is For | Pull Command | Links |")
        lines.append("| --- | --- | --- | --- |")
        for slug in slugs:
            entry = images_meta[slug]
            live = live_by_slug.get(slug) or {}
            gl_urls = live.get("gitlab_urls") if isinstance(live.get("gitlab_urls"), dict) else {}
            repo_url = f"https://github.com/dgcosenza/{slug}-docker"
            comps = entry.get("components")
            if isinstance(comps, dict) and comps:
                for cname, cdata in comps.items():
                    purpose = str(cdata.get("purpose_en") or entry.get("purpose_en") or "").replace("|", "/")
                    gl_link = gl_urls.get(cname) or "https://gitlab.com/dgcosenza/containers/container_registry"
                    hub_link = f"https://hub.docker.com/r/dgcosenza/{cname}"
                    ghcr_link = f"https://github.com/dgcosenza/{slug}-docker/pkgs/container/{cname}"
                    lines.append(
                        f"| [`{cname}`]({gl_link}) | {purpose} | "
                        f"`registry.gitlab.com/dgcosenza/containers/{cname}:latest` | "
                        f"[Source]({repo_url}) · [Hub]({hub_link}) · [GHCR]({ghcr_link}) |"
                    )
            else:
                purpose = str(entry.get("purpose_en") or "").replace("|", "/")
                gl_link = gl_urls.get(slug) or live.get("gitlab_url") or "https://gitlab.com/dgcosenza/containers/container_registry"
                hub_link = f"https://hub.docker.com/r/dgcosenza/{slug}"
                ghcr_link = f"https://github.com/dgcosenza/{slug}-docker/pkgs/container/{slug}"
                lines.append(
                    f"| [`{slug}`]({gl_link}) | {purpose} | "
                    f"`registry.gitlab.com/dgcosenza/containers/{slug}:latest` | "
                    f"[Source]({repo_url}) · [Hub]({hub_link}) · [GHCR]({ghcr_link}) |"
                )
        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "Maintained by **Daniel G. Cosenza from FNX Labs** ([fnxlabs.net.ar](https://www.fnxlabs.net.ar/)).",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    meta = json.loads(META_PATH.read_text(encoding="utf-8"))
    st_cat, cat_data = _http_json(CATALOG_URL)
    catalog = cat_data if st_cat == 200 and isinstance(cat_data, dict) else None
    readme_md = render_gitlab_readme(meta, catalog)

    token = (os.environ.get("GITLAB_TOKEN") or "").strip()
    project_path = (os.environ.get("GITLAB_NAMESPACE") or "dgcosenza/containers").strip()
    if not token:
        print("GITLAB_TOKEN is not set; rendered README preview length:", len(readme_md))
        return 0

    encoded_proj = urllib.parse.quote(project_path, safe="")
    proj_url = f"https://gitlab.com/api/v4/projects/{encoded_proj}"
    total_repos = len(meta.get("images") or {})
    total_images = sum(
        len(e.get("components") or {}) or 1
        for e in (meta.get("images") or {}).values()
        if isinstance(e, dict)
    )
    new_desc = (
        f"Hardened multi-arch Debian 13 container registry mirror ({total_repos} repos / {total_images} images, "
        "0 fixable CVEs, Cosign signed, SLSA L3). Full purpose guide: https://catalog.fnxlabs.net.ar/"
    )

    st_desc, body_desc = _http_json(proj_url, method="PUT", token=token, payload={"description": new_desc})
    if st_desc in (200, 201):
        print(f"Updated GitLab project description for {project_path} (HTTP {st_desc}).")
    elif st_desc in (401, 403):
        print(
            f"NOTE: GITLAB_TOKEN lacks project-write API scope (HTTP {st_desc}); skipping GitLab project description/README sync."
        )
        return 0
    else:
        print(f"ERROR updating GitLab description: HTTP {st_desc}: {body_desc}", file=sys.stderr)
        return 1

    file_url = f"{proj_url}/repository/files/README.md"
    st_get, _ = _http_json(f"{file_url}?ref=main", method="GET", token=token)
    method = "PUT" if st_get == 200 else "POST"
    payload = {
        "branch": "main",
        "content": readme_md,
        "commit_message": f"docs: sync categorized {total_images}-image purpose directory from FNX Labs catalog",
    }
    st_file, body_file = _http_json(file_url, method=method, token=token, payload=payload)
    if st_file in (200, 201):
        print(f"Synced GitLab README.md for {project_path} via {method} (HTTP {st_file}, {len(readme_md)} bytes).")
        return 0
    if st_file in (401, 403):
        print(f"NOTE: GITLAB_TOKEN lacks write_repository scope (HTTP {st_file}); skipping README.md push.")
        return 0
    print(f"ERROR syncing GitLab README.md: HTTP {st_file}: {body_file}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
