#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/../scripts/ci-android-demo.sh"
log=$(mktemp)
trap 'rm -f "$log"' EXIT

check() {
  local expected=$1 rc=$2 output=$3 actual=fail
  echo "$output" > "$log"
  if should_retry "$rc" "$log"; then
    actual=retry
  fi
  if [[ "$expected" != "$actual" ]]; then
    echo "Expected $expected, got $actual for exit $rc: $output" >&2
    exit 1
  fi
}

disposed='Failed to load "/demo/flutter/integration_test/unlock_timing_test.dart": registerService: (-32000) Service connection disposed'
check retry 1 "$disposed"
check retry 1 "${disposed/registerService/getVersion}"
check fail 1 "getVersion: (-32000) Service connection disposed"
check retry 1 "device offline"
check retry 124 ""
check retry 137 ""
check fail 1 "Service connection disposed"
check fail 1 "Compilation failed"
check fail 1 "TestFailure
$disposed"
check fail 1 "Expected: true
Actual: false
Lost connection to device"
check fail 124 "EXCEPTION CAUGHT BY FLUTTER TEST FRAMEWORK"

load='Failed to load "/demo/flutter/integration_test/android_ci.dart":'
check retry 1 "$load Instance of 'VmServiceDisappearedException'"
check retry 1 "$load TimeoutException: Connecting to the VM Service timed out."
check fail 1 "VmServiceDisappearedException"
check fail 1 "Connecting to the VM Service timed out."
check fail 1 "TestFailure
$load Instance of 'VmServiceDisappearedException'"
