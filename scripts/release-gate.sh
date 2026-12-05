#!/usr/bin/env bash
# Release gate: passes if every given workflow succeeded on <commit>, or on its newest ancestor the workflow ran on,
# with only documentation changed since (the workflows skip docs-only pushes: **.md, docs/**, LICENSE-*).
# Usage: scripts/release-gate.sh <commit> <workflow file>...   (needs gh and GH_TOKEN; GITHUB_REPOSITORY or a remote)
set -euo pipefail
commit=$1
shift
repo=${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}

docs_only() {
  ! git diff-tree --no-commit-id --name-only -r --root "$1" | grep -qvE '\.md$|^docs/|^LICENSE-'
}

for wf in "$@"; do
  ok=""
  for c in $(git rev-list --max-count=50 --first-parent "$commit"); do
    runs=$(gh api "repos/$repo/actions/workflows/$wf/runs?head_sha=$c&per_page=20" \
      --jq '[.workflow_runs[] | select(.status == "completed") | .conclusion]')
    if [ "$(jq 'index("success") != null' <<<"$runs")" = true ]; then
      ok=$c
      break
    fi
    if [ "$(jq length <<<"$runs")" -gt 0 ]; then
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
