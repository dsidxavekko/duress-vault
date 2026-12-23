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

/// Types [demoSetup] into the setup screen, every PIN twice.
Future<void> fillSetup(WidgetTester t) async {
  for (final e in demoSetup.entries) {
    await t.enterText(find.byKey(Key(e.key)), e.value);
    if (e.key.endsWith('Pin')) {
      await t.enterText(find.byKey(Key('${e.key}Repeat')), e.value);
    }
  }
}

/// Fills in the setup screen with [demoSetup] and waits for the lock screen.
Future<void> createDemoVault(WidgetTester t) async {
  await pumpUntil(t, find.byKey(const Key('create')));
  await fillSetup(t);
  await t.ensureVisible(find.byKey(const Key('create')));
  await t.tap(find.byKey(const Key('create')));
  await pumpUntil(t, find.byKey(const Key('pinField')));
}

/// What is on screen without any profile data: the type of every widget, its key when it has a value key, the icon of
/// an icon, whether a button is enabled, and every text except the wallet's name and balance. The real wallet and a
/// decoy must give the same signature (docs/INTEGRATION.md §3). Colors and sizes are not in it.
String layoutSignature(WidgetTester t) => t.allWidgets.map(_describe).join(' ');

/// The keys of the texts that show profile data.
const _profileData = {'walletName', 'balance'};

String _describe(Widget w) {
  final key = w.key is ValueKey ? (w.key as ValueKey).value : null;
  final details = [
    if (key != null) '$key',
    if (w is Icon) 'icon ${w.icon?.codePoint}',
    if (w is ButtonStyleButton) w.enabled ? 'enabled' : 'disabled',
    if (w is IconButton) w.onPressed != null ? 'enabled' : 'disabled',
    if (w is Text && !_profileData.contains(key)) '"${w.data}"',
  ];
  return details.isEmpty
      ? '${w.runtimeType}'
      : '${w.runtimeType}(${details.join(', ')})';
}

/// The open wallet's name and balance, or null on the lock screen.
String? shownWallet(WidgetTester t) {
  final balance = find.byKey(const Key('balance'));
  return balance.evaluate().isEmpty
      ? null
      : '${t.widget<Text>(find.byKey(const Key('walletName'))).data} '
            '${t.widget<Text>(balance).data}';
}

/// From the lock screen: enter [pin], tap "Unlock", wait for the wallet or for "Wrong PIN" (with the button back
/// from "Checking…"), and describe the screen for the PIN scenario.
Future<ScenarioScreen> unlockAndDescribe(WidgetTester t, String pin) async {
  final balance = find.byKey(const Key('balance'));
  final wrong = find.byKey(const Key('wrongPin'));
  final idle = find.text('Unlock');
  final unlock = find.byKey(const Key('unlock'));
  await t.enterText(find.byKey(const Key('pinField')), pin);
  // The screen still moves while the keyboard opens; a tap sent too early misses the button.
  await pumpUntil(t, unlock.hitTestable());
  await t.tap(unlock);
  final end = DateTime.now().add(const Duration(seconds: 30));
  while (true) {
    await t.pump();
    await Future<void>.delayed(
      Duration.zero,
    ); // lets the isolate's answer in, also in a widget test
    if (balance.evaluate().isNotEmpty ||
        (wrong.evaluate().isNotEmpty && idle.evaluate().isNotEmpty)) {
      break;
    }
    if (DateTime.now().isAfter(end)) throw TestFailure('no result within 30 s');
  }
  final wallet = shownWallet(t);
  return ScenarioScreen(
    wallet: wallet,
    layout: layoutSignature(t),
    message: wallet != null ? null : t.widget<Text>(wrong).data,
  );
}

/// From an open wallet back to the lock screen.
Future<void> lockWallet(WidgetTester t) async {
  await t.tap(find.byKey(const Key('lock')));
  await pumpUntil(t, find.byKey(const Key('pinField')));
}

/// Starts the app again with none of its state in memory. The process stays the same, which is enough here: the demo
/// keeps its state in widgets and unlocks in an isolate of its own. A wallet with globals or native services has to
/// restart the process (docs/INTEGRATION.md §3).
Future<void> restartApp(WidgetTester t) async {
  await t.pumpWidget(const SizedBox());
  await t.pumpWidget(const DemoApp());
  await pumpUntil(t, find.byKey(const Key('pinField')));
}

/// Keys of [appState] that the system or the Flutter engine writes on its own schedule, whatever the app does: shader
/// caches (Impeller on Vulkan saves its own a few seconds after the first launch), launch pictures, saved window state,
/// and AndroidX ProfileInstaller's marker, which appears a few seconds after the first launch. For `ignoreStateKeys`,
/// so that the report names what they hid.
const systemStateKeys = [
  '*/code_cache/com.android.*',
  '*/code_cache/flutter.impeller.vkcache',
  '*/files/profileInstalled',
  '*/files/profileinstaller_*',
  '/Library/Caches/com.apple.*',
  '/Library/Caches/*/com.apple.*',
  '/Library/SplashBoard*',
  '/Library/Saved Application State*',
];

/// The app's persistent state outside the vault, for the PIN scenario: every file and directory under the app's
/// data directory (Android: `/data/data/<app>`; iOS: Library and Documents), caches included, with its size and a hash
/// of its content. Only the vault file itself changes on every attempt by design (it is re-encrypted), so only its size
/// counts. The path is compared as a whole: a prefix would also match `settings.json` next to a directory `s`.
///
/// Not seen: the Keychain and the Keystore, iOS `tmp`, shared or external storage, anything on a server.
Future<Map<String, String>> appState() async {
  final support = await getApplicationSupportDirectory();
  final vault = await vaultPath();
  final roots = Platform.isIOS
      ? [support.parent, await getApplicationDocumentsDirectory()]
      : [support.parent];
  final state = <String, String>{};
  for (final root in roots) {
    final pending = [root];
    while (pending.isNotEmpty) {
      for (final e in pending.removeLast().listSync(followLinks: false)) {
        final rel = e.path.substring(root.parent.path.length);
        if (e is Directory) {
          state[rel] = 'dir';
          pending.add(e);
        } else if (e is Link) {
          state[rel] = 'link to ${e.targetSync()}';
        } else if (e is File) {
          final size = '${e.lengthSync()} bytes';
          state[rel] = e.path == vault ? size : '$size, fnv ${_fnv(e)}';
        }
      }
    }
  }
  return state;
}

/// FNV-1a over the whole file, read in blocks: databases change in place, without changing their size.
String _fnv(File file) {
  var h = 0x811c9dc5;
  final input = file.openSync();
  try {
    while (true) {
      final block = input.readSync(65536);
      if (block.isEmpty) return h.toRadixString(16);
      for (final b in block) {
        h = ((h ^ b) * 0x01000193) & 0xffffffff;
      }
    }
  } finally {
    input.closeSync();
  }
}
