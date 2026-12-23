#!/usr/bin/env bash
# Host tests of the generated Kotlin and Swift code (Swift on macOS only). Generate it first:
#   LANGUAGES="kotlin swift" scripts/gen-bindings.sh && tests/host-bindings/run.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET="$(scripts/cargo-target-dir.sh)/${PROFILE:-debug}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The Kotlin compiler and desktop JNA shipped with the pinned Gradle distribution, as in scripts/interop-v1.sh.
mkdir "$work/gradle"
echo 'tasks.register("home") { doLast { println(gradle.gradleHomeDir) } }' > "$work/gradle/build.gradle"
lib="$(android/gradlew --quiet --console=plain -p "$work/gradle" home)/lib"
stdlib=("$lib"/kotlin-stdlib-[0-9]*.jar)
jna=("$lib"/plugins/jna-[0-9]*.jar)
classpath="${stdlib[0]}:${jna[0]}"
java -cp "$lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -nowarn -no-stdlib -no-reflect -classpath "$classpath" \
  bindings/kotlin/uniffi/duress_ffi/duress_ffi.kt tests/host-bindings/Bindings.kt -d "$work/bindings.jar"
# JNA prints every error that a callback lets escape; the test makes some on purpose.
java -Djna.library.path="$TARGET" -cp "$work/bindings.jar:$classpath" BindingsKt 2> "$work/log" ||
  { cat "$work/log" >&2; exit 1; }

if [ "$(uname)" = Darwin ]; then
  clang -dynamiclib tests/host-bindings/free_spy.c -o "$work/libfree_spy.dylib"
  swiftc -Xcc "-fmodule-map-file=$PWD/bindings/swift/duress_ffiFFI.modulemap" \
    bindings/swift/duress_ffi.swift tests/host-bindings/main.swift -L "$TARGET" -lduress_ffi -L "$work" -lfree_spy \
    -Xlinker -rpath -Xlinker "$TARGET" -Xlinker -rpath -Xlinker "$work" -o "$work/swift"
  DYLD_INSERT_LIBRARIES="$work/libfree_spy.dylib" "$work/swift"
fi
