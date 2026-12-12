// End-to-end on a device/emulator: setup (a 4-digit PIN is refused), the PIN scenario from package:duress
// (real, duress, wrong and panic PINs; the real wallet gone after panic), then the device binding and backup exclusion.
//   flutter test integration_test -d <device>
import 'dart:io';

import 'package:duress/duress.dart';
import 'package:duress/pin_scenario.dart';
import 'package:duress_demo/main.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:material_ui/material_ui.dart';

import 'common.dart';

Uint8List _pin(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('real, duress, wrong and panic PINs', (t) async {
    await resetDemo();
    await t.pumpWidget(const DemoApp());
    await pumpUntil(t, find.byKey(const Key('create')));

    final setup = demoSetup;
    for (final e in setup.entries) {
      await t.enterText(find.byKey(Key(e.key)), e.value);
    }
    // A 4-digit PIN is rejected (docs/SPEC.md §10.2), then the valid one is accepted.
    await t.enterText(find.byKey(const Key('decoyPin')), '1379');
    await t.ensureVisible(find.byKey(const Key('create')));
    await t.tap(find.byKey(const Key('create')));
    await pumpUntil(t, find.text('PINs must have at least 6 digits'));
    await t.enterText(find.byKey(const Key('decoyPin')), setup['decoyPin']!);
    // A multibyte name appears in both the secret and the JSON settings.
    await t.enterText(find.byKey(const Key('decoyName')), '界' * 700);
    await t.ensureVisible(find.byKey(const Key('create')));
    await t.tap(find.byKey(const Key('create')));
    await pumpUntil(
      t,
      find.textContaining('Wallet name or balance is too long.'),
    );
    expect(File(await vaultPath()).existsSync(), isFalse);
    await t.enterText(find.byKey(const Key('decoyName')), setup['decoyName']!);
    await t.ensureVisible(find.byKey(const Key('create')));
    await t.tap(find.byKey(const Key('create')));
    await pumpUntil(t, find.byKey(const Key('pinField')));

    // The PIN scenario every wallet can run against its own UI (package:duress/pin_scenario.dart): real, duress,
    // wrong and panic PINs, the decoy looks like the real wallet, after panic the real PIN looks like a wrong one,
    // and the app's files and settings outside the vault do not depend on the open profile.
    final report = await runPinScenario(
      realPin: setup['realPin']!,
      duressPin: setup['decoyPin']!,
      panicPin: setup['panicPin']!,
      unlock: (pin) => unlockAndDescribe(t, pin),
      lock: () => lockWallet(t),
      persistentState: appState,
      log: debugPrint,
    );
    debugPrint(report.format());
    // One line for the combined checker report: duress_check.py --all --device-report <this test's output>.
    debugPrint(report.toReportLine(device: Platform.operatingSystem));
    expect(report.passed, isTrue, reason: report.format());

    // Read the platform secret again in the host app (Keychain on the iOS simulator).
    // A changed secret must fail even with the right PIN. The original must still work.
    final path = await vaultPath();
    expect(File(path).lengthSync(), vaultFileLen());
    final key = await deviceSecret();
    final other = Uint8List.fromList(key)..[0] ^= 1;
    final pin = _pin(setup['decoyPin']!);
    try {
      expect(
        () => Vault.withFile(
          path: path,
          config: VaultConfig(deviceSecret: other),
        ).unlock(pin: pin),
        throwsA(isA<CorruptDuressException>()),
      );
      final session = Vault.withFile(
        path: path,
        config: VaultConfig(deviceSecret: key),
      ).unlock(pin: pin);
      session.wipe();
    } finally {
      for (final bytes in [key, other, pin]) {
        bytes.fillRange(0, bytes.length, 0);
      }
    }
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
