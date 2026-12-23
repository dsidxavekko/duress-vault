#!/usr/bin/env bash
# Only a tag signed by a maintainer's key in .github/allowed_signers (SSH signatures) is released, and only from main.
# The list of keys is read from main too: the tagged commit must not decide which keys to trust.
# Usage: scripts/verify-tag.sh <tag> <commit of the workflow run>
set -euo pipefail
tag=$1
commit=$2
die() { echo "::error::$1" >&2; exit 1; }

# Checkout stores a tag push as a lightweight tag, so fetch the annotated tag object itself before verifying it.
git fetch --no-tags --force origin "+refs/tags/$tag:refs/tags/$tag" "+refs/heads/main:refs/remotes/origin/main"
[ "$(git cat-file -t "refs/tags/$tag")" = tag ] || die "$tag is not an annotated tag"
[ "$(git rev-parse "refs/tags/$tag^{commit}")" = "$commit" ] || die "$tag does not point to $commit"
git merge-base --is-ancestor "$commit" refs/remotes/origin/main || die "$tag is not on main"

signers=$(mktemp)
trap 'rm -f "$signers"' EXIT
git show refs/remotes/origin/main:.github/allowed_signers > "$signers"
git -c gpg.ssh.allowedSignersFile="$signers" verify-tag "$tag"
