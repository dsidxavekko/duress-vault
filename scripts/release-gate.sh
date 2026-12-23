#!/usr/bin/env bash
# Release gate: passes if the newest run of every given workflow succeeded on <commit>, or on its newest ancestor the
# workflow ran on, with only documentation changed since (the workflows skip docs-only pushes, see docs-only.sh).
# Usage: scripts/release-gate.sh <commit> <workflow file>...   (needs gh and GH_TOKEN; GITHUB_REPOSITORY or a remote)
set -euo pipefail
scripts=$(dirname "$0")
commit=$1
shift
repo=${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}

for wf in "$@"; do
  ok=""
  for c in $(git rev-list --max-count=50 --first-parent "$commit"); do
    # Runs of main only: a pull request run tests a merge commit, not this one.
    runs=$(gh api "repos/$repo/actions/workflows/$wf/runs?head_sha=$c&branch=main&per_page=100" \
      --jq '[.workflow_runs[] | select(.event != "pull_request") | {id, status, conclusion, updated_at}]')
    # A run that is being repeated has no result yet, and an earlier success says nothing about it.
    if [ "$(jq 'all(.status == "completed")' <<<"$runs")" != true ]; then
      echo "::error::$wf is still running on ${c:0:7}: wait for it, then run the release again"
      exit 1
    fi
    # Judge the most recently finished run of this SHA, so a failed rerun is not hidden by an earlier success.
    # Each run carries the state of its latest attempt; run_attempt is per run id, so it must not be compared across
    # runs (a push run and a workflow_dispatch run on the same SHA). ISO-8601 timestamps sort as strings.
    latest=$(jq -r 'sort_by([.updated_at, .id]) | last | .conclusion // empty' <<<"$runs")
    if [ "$latest" = success ]; then
      ok=$c
      break
    fi
    if [ -n "$latest" ]; then
      echo "::error::$wf did not succeed on ${c:0:7}: fix it and push again before tagging"
      exit 1
    fi
    # Assigned first: inside a condition, `set -e` would not stop on a failure of the script.
    docs=$(bash "$scripts/docs-only.sh" "$c")
    if [ "$docs" != true ]; then
      echo "::error::$wf has no completed run for ${c:0:7}, which changes code: push it to main and wait for CI"
      exit 1
    fi
  done
  if [ -z "$ok" ]; then
    echo "::error::no successful $wf run found within 50 commits of ${commit:0:7}"
    exit 1
  fi
  echo "$wf: success on ${ok:0:7}"
done
