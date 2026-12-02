// End-to-end on a device/emulator: setup → duress PIN → wrong PIN → real PIN → panic PIN → real PIN gone.
//   flutter test integration_test -d <device>
import 'dart:io';

import 'package:duress/duress.dart';
import 'package:duress_demo/main.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:material_ui/material_ui.dart';

/// Vault work runs in an isolate, so pumpAndSettle cannot wait for it; poll for the expected widget.
Future<void> pumpUntil(
  WidgetTester t,
  Finder f, {
  Duration timeout = const Duration(seconds: 30),
}) async {
  final end = DateTime.now().add(timeout);
  while (DateTime.now().isBefore(end)) {
    await t.pump(const Duration(milliseconds: 100));
    if (f.evaluate().isNotEmpty) return;
  }
  throw TestFailure('timed out waiting for $f');
}

Uint8List _pin(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('real, duress, wrong and panic PINs', (t) async {
    await resetDemo();
    await t.pumpWidget(const DemoApp());
    await pumpUntil(t, find.byKey(const Key('create')));

    final setup = {
      'realPin': '482915',
      'realName': 'Savings',
      'realBalance': '2.5 BTC',
      'decoyPin': '135791',
      'decoyName': 'Everyday',
      'decoyBalance': '0.004 BTC',
      'panicPin': '246802',
    };
    for (final e in setup.entries) {
      await t.enterText(find.byKey(Key(e.key)), e.value);
    }
    // A 4-digit PIN is rejected (docs/SPEC.md §10.2), then the valid one is accepted.
    await t.enterText(find.byKey(const Key('decoyPin')), '1379');
    await t.ensureVisible(find.byKey(const Key('create')));
    await t.tap(find.byKey(const Key('create')));
    await pumpUntil(t, find.text('PINs must have at least 6 digits'));
    await t.enterText(find.byKey(const Key('decoyPin')), setup['decoyPin']!);
    await t.ensureVisible(find.byKey(const Key('create')));
    await t.tap(find.byKey(const Key('create')));
    await pumpUntil(t, find.byKey(const Key('pinField')));

    Future<void> unlock(String pin) async {
      await t.enterText(find.byKey(const Key('pinField')), pin);
      await t.tap(find.byKey(const Key('unlock')));
    }

    Future<String> openWallet(String pin) async {
      await unlock(pin);
      await pumpUntil(t, find.byKey(const Key('balance')));
      final balance = t.widget<Text>(find.byKey(const Key('balance'))).data!;
      await t.tap(find.byKey(const Key('lock')));
      await pumpUntil(t, find.byKey(const Key('pinField')));
      return balance;
    }

    Future<void> expectWrong(String pin) async {
      await unlock(pin);
      await pumpUntil(t, find.byKey(const Key('wrongPin')));
    }

    expect(await openWallet('135791'), '0.004 BTC'); // duress PIN → decoy
    await expectWrong('9999');
    expect(await openWallet('482915'), '2.5 BTC'); // real PIN → real wallet
    expect(
      await openWallet('246802'),
      '0.004 BTC',
    ); // panic PIN → same decoy...
    await expectWrong('482915'); // ...and the real wallet is gone
    expect(await openWallet('135791'), '0.004 BTC'); // decoy still works

    // The file is bound to this device: without the platform's device secret it does not open at all.
    final path = await vaultPath();
    expect(File(path).lengthSync(), vaultFileLen());
    expect(
      () => Vault.withFile(
        path: path,
        config: VaultConfig(minUnlockMs: 0),
      ).unlock(pin: _pin('135791')),
      throwsA(isA<CorruptDuressException>()),
    );
    // The vault's directory stays out of OS backups (docs/INTEGRATION.md §4): on iOS through the directory flag,
    // which must survive the library replacing the file on every write; on Android through the manifest.
    if (Platform.isIOS) {
      expect(
        await const MethodChannel('duress/device')
            .invokeMethod<bool>('isExcludedFromBackup', File(path).parent.path),
        isTrue,
      );
    }
    final secret = await deviceSecret();
    expect(secret.length, 32);
    expect(
      await deviceSecret(),
      secret,
      reason: 'device secret must be stable',
    );
  });
}
