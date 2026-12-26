// Widget checks for the demo's screens: recovery after a failed unlock, no reset during an unlock, a frozen setup
// form, and controls that stay reachable on small screens. No vault is opened here: the platform channel and the
// callbacks are stand-ins, and every file lives in a temporary directory.
import 'dart:async';
import 'dart:io';

import 'package:duress_demo/main.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:path_provider_platform_interface/path_provider_platform_interface.dart';
import 'package:plugin_platform_interface/plugin_platform_interface.dart';

class _TempPaths extends Fake
    with MockPlatformInterfaceMixin
    implements PathProviderPlatform {
  final String root;
  _TempPaths(this.root);

  @override
  Future<String?> getApplicationSupportPath() async => root;
}

Widget _app(Widget home) => MaterialApp(home: home);

Future<void> _openMenu(WidgetTester tester) async {
  await tester.tap(find.byKey(const Key('menu')));
  await tester.pumpAndSettle();
}

/// Chooses "Reset demo" in the open menu and confirms it.
Future<void> _reset(WidgetTester tester) async {
  await tester.tap(find.text('Reset demo'));
  await tester.pumpAndSettle();
  await tester.tap(find.byKey(const Key('confirmReset')));
}

/// The setup form with a valid entry in every field; [changes] replaces some of them.
Future<Map<String, String>?> _submitSetup(
  WidgetTester tester, [
  Map<String, String> changes = const {},
]) async {
  Map<String, String>? submitted;
  await tester.pumpWidget(
    _app(SetupScreen(key: UniqueKey(), onCreate: (v) async => submitted = v)),
  );
  for (final e in {..._setup, ..._repeats, ...changes}.entries) {
    await tester.enterText(find.byKey(Key(e.key)), e.value);
  }
  await tester.ensureVisible(find.byKey(const Key('create')));
  await tester.tap(find.byKey(const Key('create')));
  await tester.pump();
  return submitted;
}

const _setup = {
  'realPin': '482915',
  'realName': 'Savings',
  'realBalance': '1',
  'decoyPin': '135791',
  'decoyName': 'Everyday',
  'decoyBalance': '2',
  'panicPin': '246802',
};
const _repeats = {
  'realPinRepeat': '482915',
  'decoyPinRepeat': '135791',
  'panicPinRepeat': '246802',
};

void main() {
  group('LockScreen', () {
    testWidgets(
      'an unlock that throws re-enables Unlock and allows one deliberate retry',
      (tester) async {
        var calls = 0;
        await tester.pumpWidget(
          _app(
            LockScreen(
              onUnlock: (_) async {
                calls++;
                throw const FileSystemException('disk full');
              },
              onReset: () async {},
            ),
          ),
        );
        await tester.enterText(find.byKey(const Key('pinField')), '123456');
        await tester.tap(find.byKey(const Key('unlock')));
        await tester.pumpAndSettle();
        expect(calls, 1);
        expect(find.byKey(const Key('unlockFailed')), findsOneWidget);
        expect(find.byKey(const Key('wrongPin')), findsNothing);
        expect(find.text('Unlock'), findsOneWidget);

        // Nothing is replayed on its own; the next tap starts exactly one new request.
        await tester.pump(const Duration(seconds: 5));
        expect(calls, 1);
        await tester.enterText(find.byKey(const Key('pinField')), '123456');
        await tester.tap(find.byKey(const Key('unlock')));
        await tester.pumpAndSettle();
        expect(calls, 2);
      },
    );

    testWidgets('a rejected PIN says Wrong PIN, not a failure', (tester) async {
      await tester.pumpWidget(
        _app(LockScreen(onUnlock: (_) async => false, onReset: () async {})),
      );
      await tester.enterText(find.byKey(const Key('pinField')), '123456');
      await tester.tap(find.byKey(const Key('unlock')));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('wrongPin')), findsOneWidget);
      expect(find.byKey(const Key('unlockFailed')), findsNothing);
    });

    // The frame that shows the result must not also build a new field: only a refused PIN stays on this screen, so that
    // work would make its result appear later than a wallet.
    testWidgets('the PIN field is emptied when the check starts, not with the '
        'result', (tester) async {
      final unlock = Completer<bool>();
      final pins = <String>[];
      await tester.pumpWidget(
        _app(
          LockScreen(
            onUnlock: (pin) {
              pins.add(pin);
              return unlock.future;
            },
            onReset: () async {},
          ),
        ),
      );
      final field = find.byKey(const Key('pinField'));
      TextEditingController controller() =>
          tester.widget<TextField>(field).controller!;
      await tester.enterText(field, '123456');
      await tester.tap(find.byKey(const Key('unlock')));
      await tester.pump();
      expect(pins, ['123456']);
      expect(controller().text, isEmpty);

      await tester.enterText(field, '99');
      await tester.pump();
      expect(controller().text, isEmpty, reason: 'typed during the check');

      final before = controller();
      unlock.complete(false);
      await tester.pump();
      expect(find.byKey(const Key('wrongPin')), findsOneWidget);
      expect(controller(), same(before));
    });

    testWidgets('Reset demo is unavailable while an unlock is pending', (
      tester,
    ) async {
      final unlock = Completer<bool>();
      var resets = 0;
      await tester.pumpWidget(
        _app(
          LockScreen(
            onUnlock: (_) => unlock.future,
            onReset: () async => resets++,
          ),
        ),
      );
      await tester.enterText(find.byKey(const Key('pinField')), '123456');
      await tester.tap(find.byKey(const Key('unlock')));
      await tester.pump();
      expect(find.text('Checking…'), findsOneWidget);
      await _openMenu(tester);
      expect(find.text('Reset demo'), findsNothing);
      expect(resets, 0);

      unlock.complete(false);
      await tester.pumpAndSettle();
      await _openMenu(tester);
      await tester.tap(find.text('Reset demo'));
      await tester.pumpAndSettle();
      expect(resets, 0, reason: 'asks first');
      await tester.tap(find.text('Cancel'));
      await tester.pumpAndSettle();
      expect(resets, 0);
      await _openMenu(tester);
      await _reset(tester);
      await tester.pumpAndSettle();
      expect(resets, 1);
    });

    testWidgets(
      'Unlock and a second reset are unavailable while a reset is pending',
      (tester) async {
        final reset = Completer<void>();
        var resets = 0, unlocks = 0;
        await tester.pumpWidget(
          _app(
            LockScreen(
              onUnlock: (_) async {
                unlocks++;
                return false;
              },
              onReset: () {
                resets++;
                return reset.future;
              },
            ),
          ),
        );
        await _openMenu(tester);
        await _reset(tester);
        await tester.pumpAndSettle();
        expect(resets, 1);

        await _openMenu(tester);
        expect(find.text('Reset demo'), findsNothing);
        await tester.enterText(find.byKey(const Key('pinField')), '123456');
        await tester.tap(find.byKey(const Key('unlock')));
        await tester.testTextInput.receiveAction(TextInputAction.done);
        await tester.pumpAndSettle();
        expect(unlocks, 0);

        reset.complete();
        await tester.pumpAndSettle();
        expect(resets, 1);
      },
    );

    testWidgets(
      'Unlock stays reachable on a small screen with the keyboard open',
      (tester) async {
        tester.view.devicePixelRatio = 1;
        tester.view.physicalSize = const Size(320, 568);
        tester.view.viewInsets = const FakeViewPadding(bottom: 280);
        addTearDown(tester.view.reset);
        var calls = 0;
        await tester.pumpWidget(
          _app(
            LockScreen(
              onUnlock: (_) async {
                calls++;
                return false;
              },
              onReset: () async {},
            ),
          ),
        );
        for (var i = 0; i < 2; i++) {
          await tester.enterText(find.byKey(const Key('pinField')), '123456');
          await tester.ensureVisible(find.byKey(const Key('unlock')));
          await tester.pumpAndSettle();
          await tester.tap(find.byKey(const Key('unlock')));
          await tester.pumpAndSettle();
        }
        expect(tester.takeException(), isNull);
        expect(find.byKey(const Key('wrongPin')), findsOneWidget);
        expect(calls, 2);
      },
    );
  });

  testWidgets('a long balance scrolls and Lock stays reachable', (
    tester,
  ) async {
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = const Size(390, 844);
    addTearDown(tester.view.reset);
    var locked = false;
    await tester.pumpWidget(
      _app(
        WalletScreen(
          wallet: WalletView('Main', List.filled(40, '1234567890 ').join()),
          onLock: () => locked = true,
        ),
      ),
    );
    expect(tester.takeException(), isNull);
    await tester.scrollUntilVisible(find.byKey(const Key('lock')), 200);
    await tester.tap(find.byKey(const Key('lock')));
    expect(locked, isTrue);
  });

  testWidgets(
    'the setup form is frozen while the vault is created and editable after a failure',
    (tester) async {
      final create = Completer<void>();
      Map<String, String>? submitted;
      await tester.pumpWidget(
        _app(
          SetupScreen(
            onCreate: (v) {
              submitted = v;
              return create.future;
            },
          ),
        ),
      );
      final fields = {..._setup, ..._repeats};
      for (final e in fields.entries) {
        await tester.enterText(find.byKey(Key(e.key)), e.value);
      }
      await tester.ensureVisible(find.byKey(const Key('create')));
      await tester.tap(find.byKey(const Key('create')));
      await tester.pump();
      expect(find.text('Creating…'), findsOneWidget);
      expect(submitted, _setup);
      for (final key in fields.keys) {
        expect(
          tester.widget<TextField>(find.byKey(Key(key))).readOnly,
          isTrue,
          reason: key,
        );
      }

      create.completeError(StateError('storage full'));
      await tester.pumpAndSettle();
      expect(find.textContaining('Could not create the vault'), findsOneWidget);
      for (final key in fields.keys) {
        expect(
          tester.widget<TextField>(find.byKey(Key(key))).readOnly,
          isFalse,
          reason: key,
        );
      }
    },
  );

  group('SetupScreen', () {
    testWidgets('refuses a panic PIN that a typing error can hit', (
      tester,
    ) async {
      // One or two typing errors away from the real or the duress PIN.
      for (final pin in [
        '482916',
        '482906',
        '4829155',
        '482951',
        '842951',
        '135792',
        '135719',
        '4829157306', // begins with the real PIN
      ]) {
        final submitted = await _submitSetup(tester, {
          'panicPin': pin,
          'panicPinRepeat': pin,
        });
        expect(submitted, isNull, reason: pin);
        expect(find.textContaining('too close'), findsOneWidget, reason: pin);
      }
      expect(await _submitSetup(tester), _setup);
    });

    testWidgets('asks for every PIN twice', (tester) async {
      for (final key in _repeats.keys) {
        expect(await _submitSetup(tester, {key: '999999'}), isNull);
        expect(find.textContaining('are not the same'), findsOneWidget);
        expect(await _submitSetup(tester, {key: ''}), isNull);
        expect(find.text('Fill in every field'), findsOneWidget);
      }
    });

    testWidgets('does not trim a PIN: a space is refused', (tester) async {
      for (final pin in [' 482915', '482915 ', '482 915']) {
        final submitted = await _submitSetup(tester, {
          'realPin': pin,
          'realPinRepeat': pin,
        });
        expect(submitted, isNull, reason: '"$pin"');
        expect(find.text('PINs must not contain spaces'), findsOneWidget);
      }
      final submitted = await _submitSetup(tester, {'realName': ' Savings '});
      expect(submitted?['realName'], 'Savings');
    });

    testWidgets('is emptied when the app is locked', (tester) async {
      Future<void> show(int locks) => tester.pumpWidget(
        _app(SetupScreen(locks: locks, onCreate: (_) async {})),
      );
      await show(0);
      for (final e in {..._setup, ..._repeats}.entries) {
        await tester.enterText(find.byKey(Key(e.key)), e.value);
      }
      await show(1);
      for (final key in [..._setup.keys, ..._repeats.keys]) {
        final field = tester.widget<TextField>(find.byKey(Key(key)));
        expect(field.controller!.text, isEmpty, reason: key);
      }
    });
  });

  testWidgets('no field lets the keyboard or autofill keep its text', (
    tester,
  ) async {
    Map<String, dynamic> config() => tester.testTextInput.setClientArgs!;
    await tester.pumpWidget(
      _app(LockScreen(onUnlock: (_) async => false, onReset: () async {})),
    );
    await tester.showKeyboard(find.byKey(const Key('pinField')));
    final configs = {'pinField': config()};
    await tester.pumpWidget(_app(SetupScreen(onCreate: (_) async {})));
    for (final key in [..._setup.keys, ..._repeats.keys]) {
      await tester.showKeyboard(find.byKey(Key(key)));
      configs[key] = config();
    }
    for (final MapEntry(:key, value: c) in configs.entries) {
      final pin = key.toLowerCase().contains('pin');
      expect(c['obscureText'], pin, reason: key);
      if (pin) {
        expect((c['inputType'] as Map)['password'], isTrue, reason: key);
      }
      expect(c['autofill'], isNull, reason: key);
      expect(c['autocorrect'], isFalse, reason: key);
      expect(c['enableSuggestions'], isFalse, reason: key);
      expect(c['enableIMEPersonalizedLearning'], isFalse, reason: key);
    }
  });

  group('DemoApp', () {
    late Directory dir;
    late File vault;
    late List<String> calls;
    late Future<Object?> Function()
    secret; // what the platform answers after the start-up check

    setUp(() {
      dir = Directory.systemTemp.createTempSync();
      PathProviderPlatform.instance = _TempPaths(dir.path);
      Directory('${dir.path}/s').createSync();
      vault = File('${dir.path}/s/c7')..writeAsBytesSync(List.filled(64, 7));
      calls = [];
    });
    tearDown(() => dir.deleteSync(recursive: true));

    Future<void> start(WidgetTester tester) async {
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        const MethodChannel('duress/device'),
        (call) {
          calls.add(call.method);
          if (call.method != 'deviceSecret') return Future.value();
          // The first call only checks that the platform can provide a secret.
          return calls.where((m) => m == 'deviceSecret').length == 1
              ? Future.value(Uint8List(32)..fillRange(0, 32, 7))
              : secret();
        },
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          const MethodChannel('duress/device'),
          null,
        ),
      );
      await tester.runAsync(() async {
        await tester.pumpWidget(const DemoApp());
        // vaultPath() and the start-up check run outside the fake clock.
        for (
          var i = 0;
          i < 50 && find.byKey(const Key('unlock')).evaluate().isEmpty;
          i++
        ) {
          await Future<void>.delayed(const Duration(milliseconds: 10));
          await tester.pump();
        }
      });
      expect(find.byKey(const Key('unlock')), findsOneWidget);
    }

    testWidgets(
      'a platform failure during unlock leaves the app usable and the file untouched',
      (tester) async {
        secret = () => Future.error(
          PlatformException(
            code: 'keystore',
            message: 'temporarily unavailable',
          ),
        );
        await start(tester);
        for (var attempt = 1; attempt <= 2; attempt++) {
          await tester.enterText(find.byKey(const Key('pinField')), '123456');
          await tester.tap(find.byKey(const Key('unlock')));
          await tester.pumpAndSettle();
          expect(find.byKey(const Key('unlockFailed')), findsOneWidget);
          expect(find.text('Unlock'), findsOneWidget);
          expect(calls.where((m) => m == 'deviceSecret').length, 1 + attempt);
        }
        expect(vault.readAsBytesSync(), List.filled(64, 7));
      },
    );

    testWidgets('a reset waits until the pending unlock has finished', (
      tester,
    ) async {
      final pending = Completer<Object?>();
      secret = () => pending.future;
      await start(tester);
      await tester.enterText(find.byKey(const Key('pinField')), '123456');
      await tester.tap(find.byKey(const Key('unlock')));
      await tester.pump();
      expect(find.text('Checking…'), findsOneWidget);
      await _openMenu(tester);
      expect(find.text('Reset demo'), findsNothing);
      expect(vault.existsSync(), isTrue);

      pending.completeError(PlatformException(code: 'keystore'));
      await tester.pumpAndSettle();
      await _openMenu(tester);
      await _reset(tester);
      await tester.runAsync(() async {
        for (
          var i = 0;
          i < 50 && find.byKey(const Key('create')).evaluate().isEmpty;
          i++
        ) {
          await Future<void>.delayed(const Duration(milliseconds: 10));
          await tester.pump();
        }
      });
      expect(vault.existsSync(), isFalse);
      expect(find.byKey(const Key('create')), findsOneWidget);
    });
  });
}
