// Native Assets build hook: registers the prebuilt duress_ffi library for the target being built under
// the asset id that the generated bindings use (`package:duress/uniffi:duress_ffi`).
//
// Prebuilt libraries are staged in native/ by the build scripts (not committed):
//   native/libduress_ffi.dylib | .so | duress_ffi.dll    host (scripts/gen-bindings.sh) — dart test
//   native/android/<abi>/libduress_ffi.so                 scripts/build-android.sh
//   native/ios/iphoneos/libduress_ffi.dylib                     scripts/build-ios.sh
//   native/ios/iphonesimulator/<arm64|x86_64>/libduress_ffi.dylib
import 'dart:io';
import 'dart:typed_data';

import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

void main(List<String> args) async {
  await build(args, (input, output) async {
    if (!input.config.buildCodeAssets) return;
    final code = input.config.code;
    final path = switch (code.targetOS) {
      OS.android =>
        'native/android/${_androidAbi(code.targetArchitecture)}/libduress_ffi.so',
      OS.iOS =>
        code.iOS.targetSdk == IOSSdk.iPhoneSimulator
            ? 'native/ios/iphonesimulator/${_appleArch(code.targetArchitecture)}/libduress_ffi.dylib'
            : 'native/ios/iphoneos/libduress_ffi.dylib',
      OS.macOS => 'native/libduress_ffi.dylib',
      OS.windows => 'native/duress_ffi.dll',
      _ => 'native/libduress_ffi.so',
    };
    final source = File.fromUri(input.packageRoot.resolve(path));
    if (!source.existsSync()) {
      throw StateError(
        'duress: prebuilt library missing at $path for ${code.targetOS}/${code.targetArchitecture}; '
        'run scripts/gen-bindings.sh, scripts/build-android.sh or scripts/build-ios.sh',
      );
    }
    if (code.targetOS == OS.macOS || code.targetOS == OS.linux) {
      _checkDesktopArch(source, path, code.targetArchitecture);
    }
    // Hand the build a copy in the hook's own output directory, never the package's source file: the staged
    // libraries in native/ must survive whatever the build does with registered assets.
    final copy = input.outputDirectory.resolve(source.uri.pathSegments.last);
    await source.copy(copy.toFilePath());
    output.dependencies.add(source.uri);
    output.assets.code.add(
      CodeAsset(
        package: input.packageName,
        name: 'uniffi:duress_ffi',
        linkMode: DynamicLoadingBundled(),
        file: copy,
      ),
    );
  });
}

String _appleArch(Architecture arch) => switch (arch) {
  Architecture.arm64 => 'arm64',
  Architecture.x64 => 'x86_64',
  _ => throw UnsupportedError('duress: no iOS simulator build for $arch'),
};

String _androidAbi(Architecture arch) => switch (arch) {
  Architecture.arm64 => 'arm64-v8a',
  Architecture.arm => 'armeabi-v7a',
  Architecture.x64 => 'x86_64',
  _ => throw UnsupportedError('duress: no Android build for $arch'),
};

/// Desktop packages ship one architecture (release: macOS arm64, Linux x86_64; a local build: the host's). Read it
/// from the library's header so a mismatch fails here with a clear message instead of as a `dlopen` error at run time.
/// Universal (fat) Mach-O files and unknown formats are left to the loader.
void _checkDesktopArch(File lib, String path, Architecture target) {
  final raf = lib.openSync();
  final Uint8List h;
  try {
    h = raf.readSync(20);
  } finally {
    raf.closeSync();
  }
  if (h.length < 20) return;
  final d = ByteData.sublistView(h);
  Architecture? found;
  if (d.getUint32(0, Endian.little) == 0xFEEDFACF) {
    // 64-bit Mach-O: cputype at offset 4.
    found = switch (d.getUint32(4, Endian.little)) {
      0x0100000C => Architecture.arm64,
      0x01000007 => Architecture.x64,
      _ => null,
    };
  } else if (h[0] == 0x7F &&
      h[1] == 0x45 &&
      h[2] == 0x4C &&
      h[3] == 0x46 &&
      h[5] == 1) {
    // Little-endian ELF: e_machine at offset 18.
    found = switch (d.getUint16(18, Endian.little)) {
      0xB7 => Architecture.arm64,
      0x3E => Architecture.x64,
      _ => null,
    };
  }
  if (found != null && found != target) {
    throw UnsupportedError(
      'duress: $path is built for $found, not $target; build it on this machine with '
      'scripts/gen-bindings.sh',
    );
  }
}
