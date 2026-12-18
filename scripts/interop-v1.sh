#!/usr/bin/env bash
# Four live writers and readers on macOS, using the same generated host bindings.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
LANGUAGES="kotlin swift dart" scripts/gen-bindings.sh
cargo build -q --locked -p duress-core --example interop_v1
TARGET="$(scripts/cargo-target-dir.sh)"
src=tests/compat/matrix
python3 -I scripts/check-doc-examples.py --mobile-dir "$work"
swiftc -Xcc "-fmodule-map-file=$PWD/bindings/swift/duress_ffiFFI.modulemap" \
  bindings/swift/duress_ffi.swift "$src/main.swift" "$work/Examples.swift" -L "$TARGET/debug" -lduress_ffi \
  -Xlinker -rpath -Xlinker "$TARGET/debug" -o "$work/swift"

# Use the Kotlin compiler and desktop JNA shipped with the pinned Gradle distribution.
mkdir "$work/gradle"
echo 'tasks.register("home") { doLast { println(gradle.gradleHomeDir) } }' > "$work/gradle/build.gradle"
lib="$(android/gradlew --quiet --console=plain -p "$work/gradle" home)/lib"
stdlib=("$lib"/kotlin-stdlib-[0-9]*.jar)
jna=("$lib"/plugins/jna-[0-9]*.jar)
classpath="${stdlib[0]}:${jna[0]}"
java -cp "$lib/*" org.jetbrains.kotlin.cli.jvm.K2JVMCompiler -no-stdlib -no-reflect -classpath "$classpath" \
  bindings/kotlin/uniffi/duress_ffi/duress_ffi.kt "$src/Matrix.kt" "$work/Examples.kt" -d "$work/matrix.jar"

mkdir "$work/dart"
cp "$src/main.dart" "$work/dart/"
cat > "$work/dart/pubspec.yaml" <<YAML
name: exchange
environment:
  sdk: '>=3.10.0 <4.0.0'
dependencies:
  duress:
    path: "$PWD/dart/duress"
YAML
(cd "$work/dart" && dart pub get)
exchange() {
  local language="$1"
  shift
  case "$language" in
    rust) "$TARGET"/debug/examples/interop_v1 "$@" ;;
    swift) "$work/swift" "$@" ;;
    kotlin) java -Djna.library.path="$TARGET/debug" -cp "$work/matrix.jar:$classpath" MatrixKt "$@" ;;
    dart) (cd "$work/dart" && dart run main.dart "$@") ;;
    *) exit 2 ;;
  esac
}
languages=(rust kotlin swift dart)
for writer in "${languages[@]}"; do
  exchange "$writer" write "$work/$writer.bin" "$writer"
  for reader in "${languages[@]}"; do
    # Successful unlocks rewrite the file. Every reader gets the original bytes.
    file="$work/$writer-$reader.bin"
    cp "$work/$writer.bin" "$file"
    exchange "$reader" read "$file" "$writer"
    echo "PASS $writer -> $reader"
  done
done
