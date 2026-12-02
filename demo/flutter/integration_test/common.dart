// Helpers shared by the demo's integration tests.
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

/// The PINs and wallets every integration test sets up.
const demoSetup = {
  'realPin': '482915',
  'realName': 'Savings',
  'realBalance': '2.5 BTC',
  'decoyPin': '135791',
  'decoyName': 'Everyday',
  'decoyBalance': '0.004 BTC',
  'panicPin': '246802',
};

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

/// Fills in the setup screen with [demoSetup] and waits for the lock screen.
Future<void> createDemoVault(WidgetTester t) async {
  await pumpUntil(t, find.byKey(const Key('create')));
  for (final e in demoSetup.entries) {
    await t.enterText(find.byKey(Key(e.key)), e.value);
  }
  await t.ensureVisible(find.byKey(const Key('create')));
  await t.tap(find.byKey(const Key('create')));
  await pumpUntil(t, find.byKey(const Key('pinField')));
}
