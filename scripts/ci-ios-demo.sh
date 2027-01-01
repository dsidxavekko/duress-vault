#!/usr/bin/env bash
# CI only (ios.yml): run the Flutter demo end to end on the iOS simulator and check its report.
#
# On GitHub's macOS runners `flutter test` often hangs without output after its Xcode build. Flutter 3.50.1 starts the
# app and the simulator's log stream at the same time, then waits without a time limit for the line in which the app
# names its Dart VM service. If that line comes before the stream is ready, Flutter would wait forever. This is the
# likely cause, not a proven one, so an attempt that hangs says what Flutter and the simulator's own log show.
# So:
#   - both tests run from one entry point, in one app launch, as on Android;
#   - an attempt is stopped 3 minutes after its Xcode build if Flutter has not found the VM service, and after
#     15 minutes in any case;
#   - there are at most three attempts, and a second failure that is not a hang is final.
# The output of the last attempt (`flutter test -v`) stays in demo/flutter/device.log for the integration checker.
# ios.yml builds the app first: on Intel runners the Xcode build alone can take over 10 minutes.
set -uo pipefail

SIMULATOR="${1:?Usage: ci-ios-demo.sh <simulator UDID>}"
ATTEMPTS="${ATTEMPTS:-3}"
VM_LIMIT="${VM_LIMIT:-180}"           # seconds from the end of the Xcode build to the VM service
ATTEMPT_LIMIT="${ATTEMPT_LIMIT:-900}" # seconds for the whole attempt
cd "$(dirname "$0")/../demo/flutter" || exit 1

seen() { grep -q "$1" device.log 2>/dev/null; }

# A process and everything it started (flutter, xcodebuild, simctl, the log stream).
tree() {
  local child
  for child in $(pgrep -P "$1"); do tree "$child"; done
  echo "$1"
}

# Asks the whole tree to stop, and kills what is left after 10 seconds.
stop_tree() {
  local pids
  pids=$(tree "$1")
  # shellcheck disable=SC2086 # one word per process
  kill -TERM $pids 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    # shellcheck disable=SC2086
    kill -0 $pids 2>/dev/null || return 0
    sleep 1
  done
  # shellcheck disable=SC2086
  kill -KILL $pids 2>/dev/null
}

# What is known about a hang: how far Flutter came, and whether the app printed the line Flutter waits for.
# Only lines since the start of the attempt count: the simulator keeps those of earlier launches.
explain_hang() {
  local step="before the end of the Xcode build" app
  seen 'Xcode build done' && step="after the Xcode build, before the app was launched"
  seen 'Waiting for VM Service port' && step="waiting for the VM service"
  seen 'VM Service URL on device' && step="after the VM service was found"
  echo "::warning::demo e2e: Flutter stopped $step"
  # perl: macOS has no timeout command, and a stuck simulator must not hang this step too.
  app=$(perl -e 'alarm shift; exec @ARGV' 60 xcrun simctl spawn "$SIMULATOR" log show --start "$started" --style compact \
    --predicate 'processImagePath ENDSWITH "/Runner" AND eventMessage CONTAINS[c] "Dart VM service is listening"' \
    2>/dev/null | grep 'Runner\[')
  if [ -n "$app" ]; then
    echo "::warning::demo e2e: the app did name its VM service in this attempt"
    echo "$app"
  else
    echo "::warning::demo e2e: no VM service line from the app in this attempt"
  fi
}

# Returns the exit code of flutter test, or 124 if the attempt was stopped.
run_attempt() {
  local pid start=$SECONDS built="" stopped=""
  # A new file each time: a process left over from a stopped attempt keeps writing into the removed one, and a log from
  # an earlier step is never read.
  rm -f device.log
  started=$(date '+%Y-%m-%d %H:%M:%S')
  echo "attempt started at $started"
  flutter test -v integration_test/android_ci.dart -d "$SIMULATOR" \
    --dart-define=DURESS_CHECK_RUN_ID="${DURESS_CHECK_RUN_ID:-}" > device.log 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ -z "$built" ] && seen 'Xcode build done'; then built=$SECONDS; fi
    if [ $((SECONDS - start)) -ge "$ATTEMPT_LIMIT" ]; then
      stopped="$ATTEMPT_LIMIT s after its start"
    elif [ -n "$built" ] && [ $((SECONDS - built)) -ge "$VM_LIMIT" ] && ! seen 'VM Service URL on device'; then
      stopped="$VM_LIMIT s after the Xcode build, without a VM service"
    fi
    if [ -n "$stopped" ]; then
      echo "::warning::demo e2e hung, stopped $stopped"
      stop_tree "$pid"
      wait "$pid" 2>/dev/null
      return 124
    fi
    sleep 1
  done
  wait "$pid"
}

failures=0
for attempt in $(seq 1 "$ATTEMPTS"); do
  run_attempt
  rc=$?
  echo "::group::flutter test -v, attempt $attempt (exit $rc)"
  cat device.log
  echo "::endgroup::"
  if [ "$rc" -eq 0 ]; then
    # The integration checker's verdict over all three parts: the static scan of the demo and the report lines the PIN
    # scenario and the timing test printed on the simulator.
    cd ../.. && exec python3 -I tools/duress-check/duress_check.py --strict --all \
      --run-id "${DURESS_CHECK_RUN_ID:-}" --device-report demo/flutter/device.log demo/flutter
  fi
  echo "::warning::demo e2e attempt $attempt failed"
  if [ "$rc" -eq 124 ]; then
    explain_hang
  else
    failures=$((failures + 1))
    [ "$failures" -ge 2 ] && break
  fi
done
exit 1
