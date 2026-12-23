#!/usr/bin/env bash
# Install a trusted local release artifact into a fresh consumer outside the checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
platform=${1:?expected android, ios or dart}
package=${2:?expected AAR or ZIP path}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "$platform" in
  android)
    cp -R tests/consumers/android "$work/app"
    cp "$package" "$work/app/duress.aar"
    mkdir "$work/app/gradle"
    cp android/gradle/verification-metadata.xml "$work/app/gradle/"
    android/gradlew -p "$work/app" assembleDebug assembleRelease
    for apk in debug/consumer-debug.apk release/consumer-release-unsigned.apk; do
      apk="$work/app/build/outputs/apk/$apk"
      for abi in arm64-v8a armeabi-v7a x86_64; do
        unzip -tq "$apk" "lib/$abi/libduress_ffi.so"
        unzip -tq "$apk" "lib/$abi/libjnidispatch.so"
      done
    done
    # JNA fails at the first call if R8 dropped the field order of a structure ($apk is the shrunk build here).
    sdk=$(python3 -I tools/duress android-paths | head -1)
    dexdump=$(find "$sdk/build-tools" -name dexdump | LC_ALL=C sort | tail -1)
    unzip -q "$apk" 'classes*.dex' -d "$work/dex"
    "$dexdump" -a "$work"/dex/classes*.dex > "$work/dex.txt"
    python3 -I - "$work/dex.txt" <<'PYTHON'
import re
import sys

wanted = {"RustBuffer", "ForeignBytes", "UniffiRustCallStatus"}
kept = set()
# "Class #N annotations:" comes right before the description of the same class.
for block in re.split(r"^Class #\d+ annotations:$", open(sys.argv[1], encoding="utf-8").read(), flags=re.M)[1:]:
    annotations, _, rest = block.partition("Class #")
    name = re.search(r"Class descriptor\s*: 'Luniffi/duress_ffi/(\w+);'", rest)
    if name and "Lcom/sun/jna/Structure$FieldOrder;" in annotations:
        kept.add(name[1])
if not wanted <= kept:
    sys.exit(f"R8 removed @Structure.FieldOrder from {sorted(wanted - kept)}")
PYTHON
    ;;
  ios)
    unzip -q "$package" -d "$work"
    mv "$work"/duress-ios-* "$work/Duress"
    cp -R tests/consumers/ios "$work/app"
    simulator=${SIMULATOR:-$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
print(next(d["udid"] for runtime, items in sorted(devices.items(), reverse=True)
           if "iOS" in runtime for d in items if d["name"].startswith("iPhone")))')}
    (cd "$work/app" && xcodebuild -scheme Consumer -destination "id=$simulator" \
        -derivedDataPath "$work/derived" -only-testing:ConsumerTests test)
    # The privacy manifest must reach the app that uses the package.
    [ -n "$(find "$work/derived/Build/Products" -path '*Duress_Duress.bundle*' -name PrivacyInfo.xcprivacy)" ] ||
      { echo "PrivacyInfo.xcprivacy is not in the built products" >&2; exit 1; }
    ;;
  dart)
    unzip -q "$package" -d "$work"
    mv "$work"/duress-dart-* "$work/duress"
    cp -R tests/consumers/dart "$work/app"
    (cd "$work/app" && dart pub get && dart run main.dart)
    ;;
  *) echo "Unknown platform: $platform" >&2; exit 2 ;;
esac
echo "PASS $platform package"
