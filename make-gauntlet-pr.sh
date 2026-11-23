#!/usr/bin/env bash
# make-gauntlet-pr — full-tree FL4WRITE review vehicle for a published repo.
# Usage: make-gauntlet-pr.sh [--refresh] <owner>/<repo> [local-workdir]
# Construction (09-01 hard-won): GitHub refuses orphan<->main PRs (no common
# history) and single-commit repos yield "no commits between" — so: base =
# empty tree COMMITTED WITH the repo root as parent (common history ✓);
# head = marker commit carrying the default-branch tree with both parents.
# Diff base->head = the ENTIRE published tree. The PR NEVER MERGES.
# After fixes on the default branch, refresh: re-run this script with --refresh
# to rebuild the target marker (new SHA -> fl4write re-reviews).
set -euo pipefail
REFRESH=0
if [ "${1:-}" = "--refresh" ]; then
  REFRESH=1
  shift
fi
R="${1:?usage: make-gauntlet-pr.sh [--refresh] <owner>/<repo> [workdir]}"
if [[ ! "$R" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
  echo "error: invalid repo '$R' (expected owner/repo)" >&2
  exit 2
fi
AUTO_WD=0
if [ -n "${2:-}" ]; then
  WD="$2"
  case "$WD" in
    -*) echo "error: workdir '$WD' must not start with '-'" >&2; exit 2 ;;
  esac
else
  WD="$(mktemp -d)"
  AUTO_WD=1
  trap 'rm -rf "$WD"' EXIT
fi

if [ ! -d "$WD/.git" ]; then
  git clone -q "https://github.com/$R.git" "$WD"
fi
cd "$WD"
DEFAULT=$(gh repo view "$R" --json defaultBranchRef --jq .defaultBranchRef.name)
if [ -z "$DEFAULT" ] || [[ "$DEFAULT" == -* ]]; then
  echo "error: could not resolve default branch for $R" >&2
  exit 1
fi
git fetch -q origin -- "$DEFAULT"
ROOT=$(git rev-list --max-parents=0 "origin/$DEFAULT" | tail -1)
EMPTY_TREE=$(git hash-object -t tree /dev/null)
BASE_C=$(git commit-tree "$EMPTY_TREE" -p "$ROOT" -m "gauntlet: empty baseline (root-anchored) — full-tree review vehicle, never merges")
HEAD_C=$(git commit-tree "origin/$DEFAULT^{tree}" -p "origin/$DEFAULT" -p "$BASE_C" -m "gauntlet: review target marker (tree identical to $DEFAULT @ $(git rev-parse --short origin/$DEFAULT))")
git push -q -f origin "$BASE_C":refs/heads/gauntlet/full-review "$HEAD_C":refs/heads/gauntlet/target

BODY="CEO order 2026-09-01: every published repo passes the hardcore FL4WRITE review+fix loop, retroactively. Base = empty tree anchored to the repo root; head = marker carrying the default-branch tree; the diff is the ENTIRE published tree. Findings get fixed on $DEFAULT; the target branch is refreshed after each fix so the PR re-reviews; loop until a full cycle returns zero Critical and zero Major. This PR never merges — it is the standing review vehicle."

if [ "$REFRESH" = "1" ]; then
  echo "target refreshed to $(git rev-parse --short origin/$DEFAULT); fl4write re-reviews on next cycle"
  exit 0
fi
# Guard: only skip if an OPEN gauntlet PR (head=gauntlet/target) exists —
# PR #1 may be a foreign PR or closed (both caused false "already open" on 09-01)
if gh pr list -R "$R" --state open --json headRefName --jq '.[].headRefName' | grep -qx 'gauntlet/target'; then
  echo "gauntlet PR already open"; exit 0
fi
gh pr create -R "$R" --base gauntlet/full-review --head gauntlet/target \
  --title "FL4WRITE retroactive gauntlet: full-tree review of published HEAD" --body "$BODY"
# Self-verify: the diff MUST be the full tree, not a delta from a shared root
sleep 3
PRN=$(gh pr list -R "$R" --state open --json number,headRefName --jq '[.[] | select(.headRefName == "gauntlet/target")] | .[0].number // empty')
if [ -n "$PRN" ]; then
  CF=$(gh pr view "$PRN" -R "$R" --json changedFiles --jq .changedFiles)
  TOTAL=$(gh api "repos/$R/git/trees/$(git rev-parse origin/$DEFAULT)" --jq '.tree | length' 2>/dev/null || echo "?")
  echo "gauntlet PR #$PRN: changed_files=$CF (tree has ~$TOTAL files)"
  if [[ "$CF" =~ ^[0-9]+$ ]] && [ "$CF" -lt 5 ]; then
    echo "WARNING: changed_files < 5 — possible delta-only diff (epoch void class). Check head is gauntlet/target, not main."
  fi
fi
