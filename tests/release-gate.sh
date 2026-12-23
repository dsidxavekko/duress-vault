#!/usr/bin/env bash
# The documentation-only filter, the release gate and the tag check, in scratch repositories with a stand-in for gh.
set -euo pipefail
scripts=$(cd "$(dirname "$0")/../scripts" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GITHUB_REPOSITORY=owner/repo RUNS="$work/runs"
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
mkdir "$work/bin" "$work/broken-git" "$work/broken-gh" "$RUNS"
real_git=$(command -v git)

# gh api <url> --jq <filter>: answers from $RUNS/<sha>, or with an empty list of runs.
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
filter=. url=
while [ $# -gt 0 ]; do
  case "$1" in api) ;; --jq) filter=$2; shift ;; *) url=$1 ;; esac
  shift
done
sha=$(sed -E 's/.*head_sha=([0-9a-f]+).*/\1/' <<<"$url")
if [ -f "$RUNS/$sha" ]; then jq -c "$filter" "$RUNS/$sha"; else jq -c "$filter" <<<'{"workflow_runs":[]}'; fi
GH
# shellcheck disable=SC2016 # the text of the stand-in, expanded when it runs
printf '#!/bin/sh\n[ "$1" = diff ] && exit 128\nexec "%s" "$@"\n' "$real_git" > "$work/broken-git/git"
printf '#!/bin/sh\nexit 1\n' > "$work/broken-gh/gh"
chmod +x "$work"/*/g*
export PATH="$work/bin:$PATH"

failures=0
# expect <pass|fail> <name> <command...>
expect() {
  local expected=$1 name=$2 actual=pass
  shift 2
  "$@" > "$work/out" 2>&1 || actual=fail
  if [ "$expected" != "$actual" ]; then
    echo "FAIL $name: expected $expected, got $actual" >&2
    sed 's/^/  /' "$work/out" >&2
    failures=$((failures + 1))
  fi
}
gate() { bash "$scripts/release-gate.sh" "$(git rev-parse HEAD)" ci.yml; }
# filter <true|false>: what the "changes" job of ci.yml sees for the newest commit
filter() { [ "$(bash "$scripts/docs-only.sh" HEAD)" = "$1" ]; }
commit() { git add -A && git commit -qm "$1"; }
# runs <sha> <id:status:conclusion:hour[:event]>...
runs() {
  local sha=$1 run id status conclusion hour event list=
  shift
  for run in "$@"; do
    IFS=: read -r id status conclusion hour event <<<"$run"
    [ "$conclusion" = null ] || conclusion="\"$conclusion\""
    list+="${list:+,}{\"id\":$id,\"status\":\"$status\",\"conclusion\":$conclusion,"
    list+="\"updated_at\":\"2026-01-01T$hour:00:00Z\",\"event\":\"${event:-push}\"}"
  done
  echo "{\"workflow_runs\":[$list]}" > "$RUNS/$sha"
}

git init -q -b main "$work/repo"
cd "$work/repo"
mkdir src docs
seq 1 40 > src/code.rs
seq 50 90 > src/test.rs
echo guide > docs/guide.md
commit base
base=$(git rev-parse HEAD)
expect pass "a root commit with code is not documentation" filter false
runs "$base" 1:completed:success:01
expect pass "success on the commit" gate

# Which run of a commit counts.
runs "$base" 1:completed:success:01 2:completed:failure:02
expect fail "a newer run failed" gate
runs "$base" 2:completed:success:02 1:completed:failure:01
expect pass "a newer run succeeded" gate
runs "$base" 2:completed:success:01 1:completed:failure:02
expect fail "an older run was repeated later and failed" gate
runs "$base" 1:completed:success:01 2:in_progress:null:02
expect fail "a newer run is in progress" gate
for status in queued waiting requested pending; do
  runs "$base" 1:completed:success:02 "2:$status:null:01"
  expect fail "a run is $status" gate
done
for conclusion in cancelled skipped neutral action_required timed_out; do
  runs "$base" "1:completed:$conclusion:01"
  expect fail "conclusion $conclusion" gate
done
runs "$base" 1:completed:success:01:pull_request
expect fail "only a pull request run" gate
runs "$base" 1:completed:success:01
PATH="$work/broken-gh:$PATH" expect fail "gh fails" gate

# Which commits may lack a run.
echo more >> docs/guide.md
commit docs
expect pass "documentation is documentation" filter true
expect pass "documentation after a success" gate
PATH="$work/broken-git:$PATH" expect fail "the filter when git diff fails" filter true
PATH="$work/broken-git:$PATH" expect fail "the gate when git diff fails" gate
git commit -q --allow-empty -m empty
expect pass "an empty commit counts as code" filter false
expect fail "an empty commit without a run" gate
git reset -q --hard HEAD^
git mv src/test.rs docs/test.md
commit "move code to docs"
expect pass "code moved to docs is a code change" filter false
expect fail "code moved to docs without a run" gate
git reset -q --hard HEAD^
git switch -qc topic
echo change >> src/code.rs
commit code
git switch -q main
git merge -q --no-ff -m merge topic
expect pass "a merge that brings code is a code change" filter false
expect fail "a merge that brings code without a run" gate

# The tag must be signed by a key that main lists, and its commit must be on main.
for key in maintainer other; do ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$work/$key"; done
signers() { echo "test@example.invalid namespaces=\"git\" $(cut -d' ' -f1,2 "$work/$1.pub")" > .github/allowed_signers; }
sign() { git -c gpg.format=ssh -c user.signingkey="$work/$1" tag -s -m "$2" "$2"; }
mkdir .github
signers maintainer
commit signers
sign maintainer v1
git tag v2
git -c tag.gpgsign=false tag -a -m v3 v3
sign other v4
git switch -qc side
echo side >> src/code.rs
commit side
sign maintainer v6
signers other
commit "other signers"
sign other v5
git switch -q main
echo later >> src/code.rs
commit later
git init -q --bare "$work/origin.git"
git push -q "$work/origin.git" main side --tags
# tag <name>: check out and fetch a tag the way actions/checkout does, then run the check
tag() {
  local clone sha
  sha=$(git -C "$work/repo" rev-parse "$1^{commit}")
  clone=$(mktemp -d "$work/clone.XXXX")
  git init -q "$clone"
  cd "$clone"
  git remote add origin "file://$work/origin.git"
  git fetch -q --no-tags --depth=1 origin "+$sha:refs/tags/$1"
  git checkout -q "refs/tags/$1"
  bash "$scripts/verify-tag.sh" "$1" "${2:-$sha}"
}
in_clone() { (tag "$@"); }
git -C "$work/origin.git" config uploadpack.allowAnySHA1InWant true
expect pass "a signed tag on main" in_clone v1
expect fail "a lightweight tag" in_clone v2
expect fail "an unsigned tag" in_clone v3
expect fail "a tag signed by a key that is not listed" in_clone v4
expect fail "a side branch that lists its own key" in_clone v5
expect fail "a side branch tagged by a maintainer" in_clone v6
expect fail "a tag that no longer points to the commit of the run" in_clone v1 "$base"

[ "$failures" = 0 ] || exit 1
echo "PASS release gate"
