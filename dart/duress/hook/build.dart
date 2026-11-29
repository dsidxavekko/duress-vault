// Native Assets build hook: registers the prebuilt duress_ffi library under the asset id that the
// generated bindings use (`package:duress/uniffi:duress_ffi`).
//
// The library is expected in `native/` (scripts/gen-bindings.sh copies the host build there).
// Shipping to Android/iOS needs per-target prebuilt libraries; this hook only covers the host.
import 'package:code_assets/code_assets.dart';
import 'package:hooks/hooks.dart';

void main(List<String> args) async {
  await build(args, (input, output) async {
    if (!input.config.buildCodeAssets) return;
    final os = input.config.code.targetOS;
    final file = switch (os) {
      OS.macOS || OS.iOS => 'libduress_ffi.dylib',
      OS.windows => 'duress_ffi.dll',
      _ => 'libduress_ffi.so',
    };
    output.assets.code.add(
      CodeAsset(
        package: input.packageName,
        name: 'uniffi:duress_ffi',
        linkMode: DynamicLoadingBundled(),
        file: input.packageRoot.resolve('native/$file'),
      ),
    );
  });
}
