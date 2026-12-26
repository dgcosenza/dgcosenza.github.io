#!/usr/bin/env bash
# Public-content check: fails if deployment-specific or personal details appear
# in tracked files or generated site output, and verifies LICENSE + attribution.
set -euo pipefail
ATTRIBUTION='Daniel G. Cosenza from FNX Labs'
FORBIDDEN='192\.168\.[0-9]+\.[0-9]+|(^|[^0-9.])100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+|10\.[0-9]+\.[0-9]+\.[0-9]+|fnxlabs-|(fnxlabs-server|srv-grappiolo|silviaotaka)\.net\.ar|fnxusa|benjacszotk|tailscale|tailnet|\.ts\.net|homelab|home server|\bfleet\b|/opt/fnx|/home/fnx|Downloads/AI|fnxrollback|docker-tag-(check|promote)|update-all|\bpc0[0-9]\b|\b(codex|claude|antigravity|opencode|grok|gemini)\b|@gmail\.com|@duck\.com|\bART\b|\baccen[t]ure\b'
fail=0
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git grep -nIiE "$FORBIDDEN" -- . ':!.github/scripts/public-check.sh' ':!.gitignore'; then
    echo "::error::Forbidden deployment-specific or personal content found in tracked files."
    fail=1
  fi
fi
if [ -d site ]; then
  if grep -rnIiE "$FORBIDDEN" site/; then
    echo "::error::Forbidden deployment-specific or personal content found in generated site/."
    fail=1
  fi
fi
[ -f LICENSE ] || { echo "::error::LICENSE file is missing at repository root."; fail=1; }
grep -qF "$ATTRIBUTION" LICENSE || { echo "::error::LICENSE must name the copyright holder as \"$ATTRIBUTION\"."; fail=1; }
grep -qF "$ATTRIBUTION" README.md || { echo "::error::README.md must name the maintainer as \"$ATTRIBUTION\"."; fail=1; }
PR_ACTOR="${PR_AUTHOR:-${GITHUB_ACTOR:-}}"
IS_DEP_BOT=false
case "$PR_ACTOR" in
  'dependabot[bot]'|'renovate[bot]') IS_DEP_BOT=true ;;
esac
CHECK_PR_TEXT=""
if [ "$IS_DEP_BOT" = "true" ]; then
  if [ -n "${PR_TITLE:-}" ]; then
    CHECK_PR_TEXT="${PR_TITLE}"
  elif [ -n "${PR_TEXT:-}" ]; then
    # Strip auto-generated commit/changelog details blocks quoted by dependency bots.
    CHECK_PR_TEXT="$(PR_TEXT_RAW="$PR_TEXT" python3 -c 'import os, re; s = os.environ.get("PR_TEXT_RAW", ""); print(re.sub(r"<details>.*?</details>", "", s, flags=re.S | re.I))')"
  fi
else
  CHECK_PR_TEXT="${PR_TEXT:-}"
fi
if [ -n "${CHECK_PR_TEXT}" ] && printf '%s' "$CHECK_PR_TEXT" | grep -nIiE "$FORBIDDEN"; then
  echo "::error::Pull request title/body contains forbidden content."
  fail=1
fi
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  if git log -1 --format=%B | grep -nIiE "$FORBIDDEN"; then
    echo "::error::Commit message contains forbidden content."
    fail=1
  fi
fi
exit "$fail"
