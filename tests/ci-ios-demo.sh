#!/usr/bin/env bash
# The attempts of scripts/ci-ios-demo.sh with stand-ins for flutter, xcrun and python3: no Xcode, no simulator.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/repo/scripts" "$work/repo/demo/flutter" "$work/bin"
cp "$root/scripts/ci-ios-demo.sh" "$work/repo/scripts/"

# Each call of flutter takes the next word of $PLAN.
cat > "$work/bin/flutter" <<'S'
#!/usr/bin/env bash
n=$(($(cat "$WORK/calls") + 1)); echo "$n" > "$WORK/calls"
echo "[ +1 ms] Xcode build done.   1,0s"
case $(echo "$PLAN" | cut -d' ' -f"$n") in
  pass) echo "VM Service URL on device: x"; echo "All tests passed!" ;;
  fail) echo "VM Service URL on device: x"; exit 1 ;;
  hang) echo "Waiting for VM Service port to be available..."; sleep 60 & echo $! >> "$WORK/children"; wait ;;
  deaf) trap '' TERM; echo "Waiting for VM Service port to be available..."; while :; do sleep 1; done ;;
  late) echo "VM Service URL on device: x"; sleep 60 & echo $! >> "$WORK/children"; wait ;;
esac
S
cat > "$work/bin/xcrun" <<'S'
#!/usr/bin/env bash
# The simulator keeps the lines of earlier launches, so the search must begin with the attempt.
[[ "$*" == *"log show --start 20"* ]] || exit 1
if [ -n "$APP_LINE" ]; then echo "$APP_LINE"; fi
S
printf '#!/usr/bin/env bash\necho "checker ran"\n' > "$work/bin/python3"
chmod +x "$work"/bin/*

# check NAME PLAN APP_LINE EXIT CALLS TEXT...: every TEXT must be in the output.
check() {
  local name=$1 plan=$2 app=$3 want=$4 calls=$5 dir="$work/$1" rc=0 text child
  shift 5
  mkdir -p "$dir"; cp -R "$work/repo" "$dir/repo"; echo 0 > "$dir/calls"; : > "$dir/children"
  WORK=$dir PLAN=$plan APP_LINE=$app VM_LIMIT=2 ATTEMPT_LIMIT=5 PATH="$work/bin:$PATH" \
    "$dir/repo/scripts/ci-ios-demo.sh" udid > "$dir/out" 2>&1 || rc=$?
  if [ "$rc" != "$want" ] || [ "$(cat "$dir/calls")" != "$calls" ]; then
    echo "$name: exit $rc, $(cat "$dir/calls") attempts; expected $want and $calls" >&2; cat "$dir/out" >&2; return 1
  fi
  for text in "$@"; do
    grep -qF -- "$text" "$dir/out" || { echo "$name: no '$text'" >&2; cat "$dir/out" >&2; return 1; }
  done
  while read -r child; do
    if kill -0 "$child" 2>/dev/null; then echo "$name: process $child was left running" >&2; return 1; fi
  done < "$dir/children"
}

line='12:00:00 Df Runner[1:2] (Flutter) flutter: The Dart VM service is listening on http://127.0.0.1:1/'
pids=()
check pass "pass" "" 0 1 "checker ran" & pids+=($!)
check hang-then-pass "hang pass" "$line" 0 2 "2 s after the Xcode build" "waiting for the VM service" \
  "the app did name its VM service" "checker ran" & pids+=($!)
check always-hangs "hang hang hang" "" 1 3 "no VM service line from the app" & pids+=($!)
check ignores-stop "deaf pass" "" 0 2 "checker ran" & pids+=($!)
check late-hang "late pass" "$line" 0 2 "5 s after its start" "after the VM service was found" & pids+=($!)
check fails-twice "fail fail pass" "" 1 2 "attempt 2 failed" & pids+=($!)
check hang-and-failures "hang fail pass" "" 0 3 "checker ran" & pids+=($!)
rc=0
for pid in "${pids[@]}"; do wait "$pid" || rc=1; done
exit "$rc"
