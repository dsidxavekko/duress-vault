// The integration tests' own driver (integration_test/common.dart) must see every file and control that could differ
// between two profiles; wallets copy it.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';
import 'package:plugin_platform_interface/plugin_platform_interface.dart';

import '../integration_test/common.dart';

class _TempPaths extends Fake
    with MockPlatformInterfaceMixin
    implements PathProviderPlatform {
  final String root;
  _TempPaths(this.root);

  @override
  Future<String?> getApplicationSupportPath() async => root;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('appState', () {
    late Directory app;
    setUp(() {
      app = Directory.systemTemp.createTempSync();
      Directory('${app.path}/files/s').createSync(recursive: true);
      PathProviderPlatform.instance = _TempPaths('${app.path}/files');
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            const MethodChannel('duress/device'),
            (_) async => null,
          );
    });
    tearDown(() => app.deleteSync(recursive: true));

    Future<Map<String, String>> withFile(String name, List<int> bytes) async {
      File('${app.path}/$name')
        ..createSync(recursive: true)
        ..writeAsBytesSync(bytes);
      return appState();
    }

    for (final name in [
      'files/settings.json', // starts like the vault directory "s"
      'files/session/db',
      'files/s.db',
      'files/prefs.json',
      'cache/last_balance.json',
      'files/cache/tmp/x',
      'databases/wallet.db',
    ]) {
      for (final size in [4, 65537, 300000]) {
        test(
          'sees other content of the same size: $name, $size bytes',
          () async {
            final real = await withFile(name, List.filled(size, 1));
            final decoy = await withFile(name, List.filled(size, 1)..last = 2);
            expect(decoy, isNot(real));
          },
        );
      }
    }

    test('compares the vault itself by size only', () async {
      final a = await withFile('files/s/c7', [1, 2, 3]);
      expect(await withFile('files/s/c7', [4, 5, 6]), a);
      expect(await withFile('files/s/c7', [4, 5]), isNot(a));
    });

    test('names a link instead of following it', () async {
      Link('${app.path}/lib').createSync('/');
      expect((await appState()).values, contains('link to /'));
    });
  });

  testWidgets('layoutSignature sees icons, disabled controls and labels', (
    t,
  ) async {
    Future<String> of(Widget w) async {
      await t.pumpWidget(MaterialApp(home: Scaffold(body: w)));
      return layoutSignature(t);
    }

    Widget button({bool on = true, String label = 'Send'}) =>
        FilledButton(onPressed: on ? () {} : null, child: Text(label));
    final normal = await of(button());
    expect(await of(button(on: false)), isNot(normal));
    expect(await of(button(label: 'Restore')), isNot(normal));
    expect(
      await of(const Icon(Icons.lock)),
      isNot(await of(const Icon(Icons.lock_open))),
    );
    // Profile data stays out: the real wallet and a decoy must compare equal.
    expect(
      await of(const Text('2.5 BTC', key: Key('balance'))),
      await of(const Text('0.004 BTC', key: Key('balance'))),
    );
  });
}
