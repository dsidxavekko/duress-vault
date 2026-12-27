#!/usr/bin/env bash
# CI only (mobile.yml): run the Flutter demo end to end on the Android emulator, retrying only when the emulator
# connection fails.
#
# On GitHub's emulators adb sometimes drops the device ("device offline", "device ... not found") while Flutter
# installs or starts the app, so the test fails with "Failed to start Dart Development Service" before running. A
# quick retry is not enough: on 2026-12-08 the device was still unstable 23 seconds later and both attempts failed.
# So:
#   - the app is built once before the first attempt, so Gradle, NDK and CMake downloads do not load the machine
#     while the emulator is starting the app;
#   - a failed attempt is retried only if its output shows a connection failure or it hung; a real test failure
#     fails at once;
#   - before a retry the adb server is restarted and the emulator must answer for 20 seconds in a row, with the
#     package manager up, before the next attempt starts (at most three attempts).
# Each attempt gets a hard 10-minute limit (a normal one takes 2–4 minutes). The output of the last attempt stays in
# demo/flutter/device.log for the integration checker.
set -uo pipefail

# A failing test takes precedence over a later disconnect or timeout.
should_retry() {
  local rc=$1 log=$2
  local infra='Failed to start Dart Development Service|device offline|device .* not found|no devices/emulators found|Lost connection to device|Unable to connect to adb daemon|Error waiting for a debug connection'
  local vm='Failed to load ".*[.]dart": .*(VmServiceDisappearedException|Connecting to the VM Service timed out[.])'
  local service='Failed to load ".*[.]dart": (registerService|getVersion): [(]-32000[)] Service connection disposed'
  if grep -Eq 'TestFailure|EXCEPTION CAUGHT BY FLUTTER TEST FRAMEWORK|Expected:|Assertion failed|assertion failed' "$log"; then
    return 1
  fi
  [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ] || grep -Eq "$infra|$service|$vm" "$log"
}

# Allow the retry policy to be tested without starting the emulator.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

DEVICE="${1:-emulator-5554}"
ATTEMPTS=3
cd "$(dirname "$0")/../demo/flutter" || exit 1
rm -f device.log # a log from an earlier step must never be read

# True when the device answers shell commands and the package manager is up for 10 checks in a row (2 s apart).
device_stable() {
  local ok=0
  for _ in $(seq 1 60); do
    if [ "$(adb -s "$DEVICE" get-state 2>/dev/null)" = "device" ] &&
      [ "$(adb -s "$DEVICE" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] &&
      adb -s "$DEVICE" shell pm path android >/dev/null 2>&1; then
      ok=$((ok + 1))
      [ "$ok" -ge 10 ] && return 0
    else
      ok=0
    fi
    sleep 2
  done
  return 1
}

recover_device() {
  adb kill-server >/dev/null 2>&1 || true
  adb start-server >/dev/null 2>&1 || true
  adb reconnect offline >/dev/null 2>&1 || true
  timeout 180 adb -s "$DEVICE" wait-for-device || return 1
  device_stable || return 1
  # A half-installed app from the failed attempt makes the next install slower and can fail it.
  adb -s "$DEVICE" uninstall io.duress.duress_demo >/dev/null 2>&1 || true
}

# The APK build needs no device. Check adb concurrently and join both before installing.
# mobile.yml already fetched the demo dependencies.
flutter build apk --debug --no-pub > build.log 2>&1 &
build_pid=$!
device_stable || echo "::warning::emulator was not stable before the first attempt"
wait "$build_pid" || { cat build.log; exit 1; }

# One install and one DDS connection per attempt. Flutter 3.50.1 needs DDS
# for its integration test event stream even when no golden files are used.
for attempt in $(seq 1 "$ATTEMPTS"); do
  # A new file each time: a process left over from a stopped attempt keeps writing into the removed one.
  rm -f device.log
  timeout --kill-after=30 600 flutter test --no-pub integration_test/android_ci.dart -d "$DEVICE" \
    --dart-define=DURESS_CHECK_RUN_ID="${DURESS_CHECK_RUN_ID:-}" > device.log 2>&1
  rc=$?
  cat device.log
  [ "$rc" -eq 0 ] && exit 0
  if ! should_retry "$rc" device.log; then
    echo "::error::demo e2e failed, no retry"
    exit 1
  fi
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    echo "::warning::demo e2e attempt $attempt hung for 10 minutes, stopped it"
  fi
  [ "$attempt" -eq "$ATTEMPTS" ] && break
  echo "::warning::demo e2e attempt $attempt lost the emulator, restarting adb and retrying"
  recover_device || echo "::warning::emulator was not stable after restarting adb"
done
exit 1
