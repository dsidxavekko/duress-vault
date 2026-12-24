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
# The kernel holds the lock (flock through Python, because macOS has no flock command), so it ends with this process.
set -euo pipefail

demo="$(cd "$(dirname "$0")/../demo/flutter" && pwd)"
lock="$demo/build/.flutter-test.lockfile"
mkdir -p "$demo/build"

exec 9>>"$lock"
if ! python3 -I -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2>/dev/null; then
  holder="$(cat "$lock")"
  echo "demo-test: another flutter test of the demo is running (pid ${holder:-unknown})." >&2
  echo "demo-test: two runs in one project directory break each other's build; start this one when it ends." >&2
  exit 75
fi
echo $$ > "$lock"

cd "$demo"
# Without descriptor 9: a Gradle or adb daemon started by the run would otherwise keep the lock.
flutter test "$@" 9>&-
