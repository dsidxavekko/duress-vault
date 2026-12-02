// Helpers shared by the demo's integration tests.
import 'dart:io';

import 'package:duress/pin_scenario.dart';
import 'package:duress_demo/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path_provider/path_provider.dart';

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

/// What is on screen without any profile data: the type of every widget, plus its key when it has a value key.
/// The real wallet and a decoy must give the same signature (docs/INTEGRATION.md §3).
String layoutSignature(WidgetTester t) => t.allWidgets
    .map(
      (w) => w.key is ValueKey
          ? '${w.runtimeType}(${(w.key as ValueKey).value})'
          : '${w.runtimeType}',
    )
    .join(' ');

/// From the lock screen: enter [pin], tap "Unlock", wait for the wallet or for "Wrong PIN" (with the button back
/// from "Checking…"), and describe the screen for the PIN scenario.
Future<ScenarioScreen> unlockAndDescribe(WidgetTester t, String pin) async {
  final balance = find.byKey(const Key('balance'));
  final wrong = find.byKey(const Key('wrongPin'));
  final idle = find.text('Unlock');
  await t.enterText(find.byKey(const Key('pinField')), pin);
  await t.tap(find.byKey(const Key('unlock')));
  final end = DateTime.now().add(const Duration(seconds: 30));
  while (true) {
    await t.pump();
    if (balance.evaluate().isNotEmpty ||
        (wrong.evaluate().isNotEmpty && idle.evaluate().isNotEmpty)) {
      break;
    }
    if (DateTime.now().isAfter(end)) throw TestFailure('no result within 30 s');
  }
  final open = balance.evaluate().isNotEmpty;
  return ScenarioScreen(
    wallet: open
        ? '${t.widget<Text>(find.byKey(const Key('walletName'))).data} '
              '${t.widget<Text>(balance).data}'
        : null,
    layout: layoutSignature(t),
    message: open ? null : t.widget<Text>(wrong).data,
  );
}

/// From an open wallet back to the lock screen.
Future<void> lockWallet(WidgetTester t) async {
  await t.tap(find.byKey(const Key('lock')));
  await pumpUntil(t, find.byKey(const Key('pinField')));
}

/// The app's persistent state outside the vault, for the PIN scenario: every file and directory under the app's
/// data directory (Android: `/data/data/<app>`; iOS: Library and Documents) with its size, and a hash of the content
/// for small files (settings such as shared_prefs/*.xml or Preferences/*.plist). The vault directory's content
/// changes on every attempt by design (it is re-encrypted), so only its sizes count. Caches are skipped, and so are
/// files the system writes on its own schedule, whatever the app does (AndroidX ProfileInstaller's marker appears
/// a few seconds after the first launch).
Future<Map<String, String>> appState() async {
  final support = await getApplicationSupportDirectory();
  final vaultDir = File(await vaultPath()).parent.path;
  final roots = Platform.isIOS
      ? [support.parent, await getApplicationDocumentsDirectory()]
      : [support.parent];
  const skip = {
    'cache',
    'Caches',
    'code_cache',
    'tmp',
    'SplashBoard',
    'Saved Application State',
    'profileInstalled',
  };
  final state = <String, String>{};
  for (final root in roots) {
    final pending = [root];
    while (pending.isNotEmpty) {
      for (final e in pending.removeLast().listSync()) {
        final name = e.path.substring(e.parent.path.length + 1);
        if (skip.contains(name)) continue;
        final rel = e.path.substring(root.parent.path.length);
        if (e is Directory) {
          state[rel] = 'dir';
          pending.add(e);
        } else if (e is File) {
          final size = e.lengthSync();
          state[rel] = e.path.startsWith(vaultDir) || size > 65536
              ? '$size bytes'
              : '$size bytes, fnv ${_fnv(e.readAsBytesSync())}';
        }
      }
    }
  }
  return state;
}

String _fnv(List<int> bytes) {
  var h = 0x811c9dc5;
  for (final b in bytes) {
    h = ((h ^ b) * 0x01000193) & 0xffffffff;
  }
  return h.toRadixString(16);
}
