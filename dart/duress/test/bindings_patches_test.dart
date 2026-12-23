// Behaviour that duress-dart-gen patches into the generated bindings (crates/duress-dart-gen/src/main.rs):
// the automatic ABI check before the first call into Rust, string interpolation in generated messages, and the
// zeroing of the scratch copies of arguments. isolates_test.dart covers the isolate patches.
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:duress/duress.dart';
import 'package:test/test.dart';

/// Body of a top-level Dart function in [src], from its signature to the matching closing brace.
String functionBody(String src, String signature) {
  final start = src.indexOf(signature);
  expect(start, isNot(-1), reason: 'generated code has no `$signature`');
  final open = src.indexOf('{', src.indexOf(')', start + signature.length));
  var depth = 0;
  for (var i = open; i < src.length; i++) {
    if (src[i] == '{') depth++;
    if (src[i] == '}' && --depth == 0) return src.substring(open, i + 1);
  }
  fail('unbalanced braces after `$signature`');
}

void main() {
  final runtime = File('lib/src/uniffi_runtime.dart').readAsStringSync();
  final bindings = File('lib/src/duress_ffi.dart').readAsStringSync();

  group('ABI check (ensureInitialized)', () {
    test('runs before anything else in every path into Rust', () {
      for (final signature in [
        'T rustCall<T>(',
        'T rustCallWithLifter<T, F>(',
      ]) {
        final body = functionBody(runtime, signature);
        expect(
          body.indexOf('ensureInitialized();'),
          allOf(isNot(-1), lessThan(body.indexOf('calloc'))),
          reason: '$signature must call ensureInitialized() first',
        );
      }
      // Every generated entry point goes through those two: no direct native call outside them.
      expect(
        RegExp(r'\brustCall(WithLifter)?\(').allMatches(bindings).length,
        greaterThan(30),
      );
    });

    test('is memoized: the checks run once, then the guard is a no-op', () {
      final body = functionBody(bindings, 'void ensureInitialized(');
      expect(body, contains('if (_uniffiInitialized) return;'));
      expect(
        body.indexOf('_uniffiInitialized = true;'),
        greaterThan(body.indexOf('_checkApiChecksums();')),
        reason: 'a failed check must not be remembered as passed',
      );
    });

    test(
      'a fresh isolate makes its first call without the app calling ensureInitialized',
      () async {
        // Globals are per isolate, so this is a first call into Rust with the guard not yet passed.
        final len = await Isolate.run(() => vaultFileLen());
        expect(len, vaultFileLen());
        expect(len, greaterThan(0));
      },
    );

    test('calling it explicitly is harmless and idempotent', () {
      ensureInitialized();
      ensureInitialized();
      expect(maxProfileDataLen(), greaterThan(0));
      // ignore: deprecated_member_use_from_same_package
      initialize();
    });
  });

  group('string interpolation in generated messages', () {
    test('no escaped interpolation holes remain', () {
      final hole = RegExp(r'(?<!\\)(\\\\)*\\\$[A-Za-z_{]');
      expect(hole.hasMatch(runtime), isFalse);
      expect(hole.hasMatch(bindings), isFalse);
      expect(
        bindings,
        contains(
          r'bindings version $bindingsVersion, scaffolding version $scaffoldingVersion',
        ),
      );
      expect(
        runtime,
        contains(r'Unexpected RustCallStatus code: ${status.ref.code}'),
      );
    });

    test('RustBuffer.toString shows its values', () {
      final buf = RustBuffer.alloc(16);
      try {
        expect(
          buf.toString(),
          matches(
            RegExp(r'^RustBuffer\{capacity: \d+, len: 16, data: Pointer'),
          ),
        );
        expect(buf.toString(), contains('capacity: ${buf.capacity},'));
      } finally {
        buf.free();
      }
    });
  });

  group('String arguments', () {
    test(
      'lower, allocationSize and write still carry the text after zeroing their UTF-8 copies',
      () {
        const text = 'blob-ключ-\u{1F511}';
        final utf = utf8.encode(text);
        final lowered = FfiConverterString.lower(text);
        try {
          expect(lowered.asUint8List(), utf);
          expect(FfiConverterString.lift(lowered), text);
        } finally {
          lowered.free();
        }
        expect(FfiConverterString.allocationSize(text), utf.length + 4);
        final out = Uint8List(utf.length + 4);
        expect(FfiConverterString.write(text, out), utf.length + 4);
        expect(FfiConverterString.read(out).value, text);
      },
    );

    test('the generated String path zeroes its scratch copies', () {
      expect(
        functionBody(runtime, 'static RustBuffer lower(String value'),
        contains('bytes.fillRange(0, bytes.length, 0);'),
      );
      expect(
        functionBody(runtime, 'static int allocationSize('),
        contains('bytes.fillRange(0, length, 0);'),
      );
      expect(
        functionBody(runtime, 'static int write(String value'),
        contains('list.fillRange(0, length, 0);'),
      );
    });
  });

  group('argument buffers', () {
    test('are wiped even if a field cannot be converted', () {
      // The device secret is in the buffer already when the number after it is refused.
      expect(
        () => FfiConverterVaultConfig.lower(
          VaultConfig(deviceSecret: Uint8List(32), minUnlockMs: -1),
        ),
        throwsArgumentError,
      );
      final buffers = RegExp(
        r'final buf = Uint8List\([^;]*;([^}]*?)return toRustBuffer\(buf\);([^}]*\}[^}]*)\}',
      ).allMatches(bindings).toList();
      expect(
        buffers.length,
        'return toRustBuffer(buf);'.allMatches(bindings).length,
      );
      expect(buffers, isNotEmpty);
      for (final m in buffers) {
        expect(m[1]!.trimLeft(), startsWith('try {'));
        expect(m[1], contains('write('));
        expect(m[2], contains('buf.fillRange(0, buf.length, 0);'));
      }
    });
  });
}
