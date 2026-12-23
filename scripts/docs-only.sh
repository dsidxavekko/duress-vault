#!/usr/bin/env bash
# Prints true if <commit> changes only documentation (**.md, docs/**, LICENSE, LICENSE-*), false otherwise. Used by
# the "changes" job of ci.yml and by the release gate, so that both apply the same rule. A failing git command fails
# the script: it must never read as "documentation only".
# Usage: scripts/docs-only.sh <commit>
set -euo pipefail
commit=$1

# Against the first parent, not with a bare `git diff-tree`, which lists nothing for a merge commit and would make any
# merge look docs-only. --no-renames lists a moved file under its old name too: moving code into docs/ removes code.
if git rev-parse -q --verify "$commit^1" >/dev/null; then
  files=$(git diff --no-renames --name-only "$commit^1" "$commit")
else
  files=$(git diff-tree --no-renames --no-commit-id --name-only -r --root "$commit")
fi

# An empty list proves nothing about documentation, so it counts as code.
if [ -z "$files" ] || grep -qvE '\.md$|^docs/|^LICENSE$|^LICENSE-' <<<"$files"; then
  echo false
else
  echo true
fi
