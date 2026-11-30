// Native Assets build hook: registers the prebuilt duress_ffi library for the target being built under
// the asset id that the generated bindings use (`package:duress/uniffi:duress_ffi`).
//
// Prebuilt libraries are staged in native/ by the build scripts (not committed):
//   native/libduress_ffi.dylib | .so | duress_ffi.dll    host (scripts/gen-bindings.sh) — dart test
//   native/android/<abi>/libduress_ffi.so                 scripts/build-android.sh
//   native/ios/<iphoneos|iphonesimulator>/libduress_ffi.dylib   scripts/build-ios.sh
import 'dart:io';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

void main(List<String> args) async {
  await build(args, (input, output) async {
    if (!input.config.buildCodeAssets) return;
    final code = input.config.code;
    final path = switch (code.targetOS) {
      OS.android => 'native/android/${_androidAbi(code.targetArchitecture)}/libduress_ffi.so',
      OS.iOS => 'native/ios/${code.iOS.targetSdk == IOSSdk.iPhoneSimulator ? 'iphonesimulator' : 'iphoneos'}'
          '/libduress_ffi.dylib',
      OS.macOS => 'native/libduress_ffi.dylib',
      OS.windows => 'native/duress_ffi.dll',
      _ => 'native/libduress_ffi.so',
    };
    final file = input.packageRoot.resolve(path);
    if (!File.fromUri(file).existsSync()) {
      throw StateError('duress: prebuilt library missing at $path for ${code.targetOS}/${code.targetArchitecture}; '
          'run scripts/gen-bindings.sh, scripts/build-android.sh or scripts/build-ios.sh');
    }
    output.assets.code.add(
      CodeAsset(
        package: input.packageName,
        name: 'uniffi:duress_ffi',
        linkMode: DynamicLoadingBundled(),
        file: file,
      ),
    );
  });
}

String _androidAbi(Architecture arch) => switch (arch) {
      Architecture.arm64 => 'arm64-v8a',
      Architecture.arm => 'armeabi-v7a',
      Architecture.x64 => 'x86_64',
      _ => throw UnsupportedError('duress: no Android build for $arch'),
    };
