#!/usr/bin/env bash
# CI only (mobile.yml): run the Flutter demo end to end on the Android emulator, with one retry.
#
# On GitHub's emulators Flutter sometimes loses the app's VM service ("Failed to start Dart Development Service")
# or adb drops the device ("device offline") before any test runs. Each attempt gets a hard 15-minute limit; before
# the retry adb reconnects and waits for the emulator to finish booting again. A real test failure fails both
# attempts. The output of the last attempt stays in demo/flutter/device.log for the integration checker.
set -uo pipefail

DEVICE="${1:-emulator-5554}"
cd "$(dirname "$0")/../demo/flutter" || exit 1

wait_for_device() {
  adb reconnect offline >/dev/null 2>&1 || true
  timeout 180 adb -s "$DEVICE" wait-for-device || return 1
  for _ in $(seq 1 90); do
    [ "$(adb -s "$DEVICE" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && return 0
    sleep 2
  done
  return 1
}

for attempt in 1 2; do
  if [ "$attempt" -gt 1 ]; then
    echo "::warning::demo e2e attempt $((attempt - 1)) failed, retrying"
    wait_for_device || echo "::warning::emulator did not come back after reconnecting"
  fi
  timeout --kill-after=30 900 flutter test integration_test -d "$DEVICE" --dart-define=DURESS_CHECK_RUN_ID="${DURESS_CHECK_RUN_ID:-}" > device.log 2>&1
  rc=$?
  cat device.log
  [ "$rc" -eq 124 ] && echo "::warning::demo e2e hung for 15 minutes, stopped it"
  [ "$rc" -eq 0 ] && exit 0
done
exit 1
