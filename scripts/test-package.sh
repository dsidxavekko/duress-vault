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
    android/gradlew -p "$work/app" assembleDebug
    apk="$work/app/build/outputs/apk/debug/consumer-debug.apk"
    for abi in arm64-v8a armeabi-v7a x86_64; do
      unzip -tq "$apk" "lib/$abi/libduress_ffi.so"
      unzip -tq "$apk" "lib/$abi/libjnidispatch.so"
    done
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
