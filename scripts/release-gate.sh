#!/usr/bin/env bash
# Release gate: passes if every given workflow succeeded on <commit>, or on its newest ancestor the workflow ran on,
# with only documentation changed since (the workflows skip docs-only pushes: **.md, docs/**, LICENSE, LICENSE-*).
# Usage: scripts/release-gate.sh <commit> <workflow file>...   (needs gh and GH_TOKEN; GITHUB_REPOSITORY or a remote)
set -euo pipefail
commit=$1
shift
repo=${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}

# Files a commit changes on the first-parent line. Against the first parent, not with a bare `git diff-tree`, which
# lists nothing for a merge commit and would make any merge look docs-only.
changed_files() {
  if git rev-parse -q --verify "$1^1" >/dev/null; then
    git diff --name-only "$1^1" "$1"
  else
    git diff-tree --no-commit-id --name-only -r --root "$1"
  fi
}

docs_only() {
  local files
  files=$(changed_files "$1")
  [ -z "$files" ] && return 0
  ! grep -qvE '\.md$|^docs/|^LICENSE$|^LICENSE-' <<<"$files"
}

for wf in "$@"; do
  ok=""
  for c in $(git rev-list --max-count=50 --first-parent "$commit"); do
    runs=$(gh api "repos/$repo/actions/workflows/$wf/runs?head_sha=$c&per_page=20" \
      --jq '[.workflow_runs[] | select(.status == "completed") | {id, conclusion, updated_at}]')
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
    if ! docs_only "$c"; then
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
