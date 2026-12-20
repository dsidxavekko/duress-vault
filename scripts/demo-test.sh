#!/usr/bin/env bash
# Run `flutter test` in demo/flutter, one run at a time.
#
# Two `flutter test` runs in the same project directory (say Android and iOS in parallel) overwrite each other's
# build/test/listener_0.dart and both fail with errors that do not name the cause. This script holds a lock for the
# whole run, so a second one stops at once and says which run holds it. Arguments go to `flutter test` unchanged:
#
#   scripts/demo-test.sh test
#   scripts/demo-test.sh integration_test -d emulator-5554
#
# A lock left by a run that was killed is taken over when its process is gone.
set -euo pipefail

demo="$(cd "$(dirname "$0")/../demo/flutter" && pwd)"
lock="$demo/build/.flutter-test.lock"
mkdir -p "$demo/build"

if ! mkdir "$lock" 2>/dev/null; then
  holder="$(cat "$lock/pid" 2>/dev/null || true)"
  if [ -n "$holder" ] && kill -0 "$holder" 2>/dev/null; then
    echo "demo-test: another flutter test of the demo is running (pid $holder: $(ps -o args= -p "$holder" | cut -c1-80))." >&2
    echo "demo-test: two runs in one project directory break each other's build; start this one when it ends." >&2
    exit 75
  fi
  echo "demo-test: taking over a lock left by pid ${holder:-unknown}, which is no longer running" >&2
  rm -rf "$lock"
  mkdir "$lock"
fi
echo $$ > "$lock/pid"
trap 'rm -rf "$lock"' EXIT

cd "$demo"
flutter test "$@"
