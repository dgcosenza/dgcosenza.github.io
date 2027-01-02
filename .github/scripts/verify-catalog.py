#!/usr/bin/env python3
"""Fail the build if the generated catalog would publish a transient, partial, or unknown state."""
from __future__ import annotations

import json
import pathlib
import re
import sys

MIN_IMAGES = 81
BESTPRACTICES_UNREGISTERED_ALLOWLIST: frozenset[str] = frozenset()
FORBIDDEN_WORDS = ("pending", "in_progress", "in progress", "queued", "unknown")


def verify_site(site: pathlib.Path, min_images: int = MIN_IMAGES) -> list[str]:
    errors: list[str] = []
    try:
        catalog = json.loads((site / "catalog.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return [f"catalog.json is unreadable or invalid JSON: {exc}"]
    try:
        page = (site / "index.html").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        return [f"index.html is unreadable: {exc}"]
    if not isinstance(catalog, dict):
        return ["catalog.json root must be a JSON object"]

    images = catalog.get("images") or []
    if not isinstance(images, list):
        return ["catalog.json images must be a JSON array"]
    if len(images) < min_images:
        errors.append(f"catalog has only {len(images)} image(s), expected at least {min_images}")

    for img in images:
        if not isinstance(img, dict):
            errors.append("catalog.json contains a non-object image entry")
            continue
        name = img.get("name", "<unnamed>")
        if img.get("ci_status") not in ("success", "failure"):
            errors.append(
                f"{name}: ci_status is {img.get('ci_status')!r}, expected a completed-run verdict"
            )
        for key in ("fixable_critical_high", "unfixed_cve_count"):
            if img.get(key) is None:
                errors.append(f"{name}: {key} is null")
        if img.get("scorecard_score") is None:
            errors.append(f"{name}: missing OpenSSF Scorecard score")
        if not img.get("bestpractices_level") and name not in BESTPRACTICES_UNREGISTERED_ALLOWLIST:
            errors.append(f"{name}: missing OpenSSF Best Practices badge level")
        if not img.get("build_date"):
            errors.append(f"{name}: missing build_date")
        if not img.get("image_digest"):
            errors.append(f"{name}: missing image_digest")
        if not img.get("gitlab_url"):
            errors.append(f"{name}: missing gitlab_url")
        if not img.get("gitlab_digest"):
            errors.append(f"{name}: missing gitlab_digest")
        if img.get("runtime_mode") not in ("rootless", "drops-privileges", "root"):
            errors.append(f"{name}: invalid or missing runtime_mode {img.get('runtime_mode')!r}")
        if not str(img.get("purpose_en") or "").strip():
            errors.append(f"{name}: missing purpose_en")
        if not str(img.get("purpose_es") or "").strip():
            errors.append(f"{name}: missing purpose_es")
        if (site / "badges").is_dir() and not (site / "badges" / name / "rootless.json").is_file():
            errors.append(f"{name}: missing badges/{name}/rootless.json")

    visible = re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", " ", page, flags=re.S)
    for word in FORBIDDEN_WORDS:
        if re.search(rf"\b{re.escape(word)}\b", visible, re.IGNORECASE):
            errors.append(f"index.html renders a transient state: {word!r}")
    if re.search(r"(?<![A-Za-z0-9/])N/A(?![A-Za-z0-9/])", visible):
        errors.append("index.html renders a partial/missing state: 'N/A'")
    if re.search(r"[\u2014\u2015]", visible):
        errors.append("index.html contains a forbidden em dash")
    if re.search(r"\u2026|(?<![./])\.{3}(?![./])", visible):
        errors.append("index.html contains a forbidden ellipsis")

    return errors


def main(argv: list[str]) -> int:
    site = pathlib.Path(argv[1] if len(argv) > 1 else "site")
    errors = verify_site(site)
    for err in errors:
        print(f"::error::{err}")
    try:
        catalog = json.loads((site / "catalog.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        catalog = None
    summary = catalog.get("summary") if isinstance(catalog, dict) else None
    if isinstance(summary, dict) and "passing_ci" in summary and "total_images" in summary:
        print(
            f"Catalog check: {summary['passing_ci']}/{summary['total_images']} passing CI "
            f"({summary.get('total_hub_images', summary['total_images'])} Hub images), "
            f"{summary.get('best_practices_passing', 0)} Best Practices passing, {len(errors)} error(s)."
        )
    else:
        print(f"Catalog check: unable to read summary, {len(errors)} error(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
