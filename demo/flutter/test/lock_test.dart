// The demo's lock rule and its handling of the device key, with a real vault behind the app: the platform channel is a
// stand-in and every file lives in a temporary directory.
import 'dart:async';
import 'dart:io';

import 'package:duress/duress.dart';
import 'package:duress/pin_scenario.dart';
import 'package:duress_demo/main.dart';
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

const _channel = MethodChannel('duress/device');

Uint8List _secret(int fill) => Uint8List(32)..fillRange(0, 32, fill);
const _pins = {'real': '482915', 'duress': '135791', 'panic': '246802'};

final _pinField = find.byKey(const Key('pinField'));
final _unlock = find.byKey(const Key('unlock'));
final _balance = find.byKey(const Key('balance'));

Uint8List _bytes(String s) => Uint8List.fromList(s.codeUnits);

void _createVault(String path) {
  Profile profile(String balance) => Profile(
    secret: _bytes(balance),
    settings: _bytes('{"name":"Main","balance":"$balance"}'),
  );
  final vault = Vault.withFile(
    path: path,
    config: VaultConfig(deviceSecret: _secret(7), minUnlockMs: 0),
  );
  final admin = vault.create(
    config: CreateConfig(kdf: KdfConfig(mCostKib: 64, tCost: 1, pCost: 1)),
    primaryPin: _bytes(_pins['real']!),
    profile: profile('2.5 BTC'),
  );
  final decoy = admin.addDecoy(
    pin: _bytes(_pins['duress']!),
    profile: profile('0.004 BTC'),
  );
  admin.addPanic(pin: _bytes(_pins['panic']!), opens: decoy, alsoWipe: []);
  admin.dispose();
  vault.dispose();
}

/// Waits in real time (vault work runs in an isolate) until [f] is on screen.
Future<void> _until(WidgetTester t, Finder f) => t.runAsync(() async {
  for (var i = 0; i < 1000 && f.evaluate().isEmpty; i++) {
    await Future<void>.delayed(const Duration(milliseconds: 10));
    await t.pump();
  }
  expect(f, findsOneWidget);
});

void _to(WidgetTester t, List<AppLifecycleState> states) {
  for (final s in states) {
    t.binding.handleAppLifecycleStateChanged(s);
  }
}

const _leave = [
  AppLifecycleState.inactive,
  AppLifecycleState.hidden,
  AppLifecycleState.paused,
];
const _return = [
  AppLifecycleState.hidden,
  AppLifecycleState.inactive,
  AppLifecycleState.resumed,
];

String _typed(WidgetTester t) =>
    t.widget<TextField>(_pinField).controller!.text;

void main() {
  late Directory dir;
  late File vault;
  late List<MethodCall> calls;
  late Object? Function(MethodCall call) secret;

  setUp(() {
    dir = Directory.systemTemp.createTempSync();
    PathProviderPlatform.instance = _TempPaths('${dir.path}/files');
    Directory('${dir.path}/files/s').createSync(recursive: true);
    vault = File('${dir.path}/files/s/c7');
    _createVault(vault.path);
    calls = [];
    secret = (_) => _secret(7);
  });
  tearDown(() => dir.deleteSync(recursive: true));

  Future<void> start(WidgetTester t, Finder first) async {
    final messenger = t.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(_channel, (call) async {
      calls.add(call);
      return call.method == 'deviceSecret' ? secret(call) : null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(_channel, null));
    addTearDown(() => _to(t, [AppLifecycleState.resumed]));
    await t.pumpWidget(const DemoApp());
    await _until(t, first);
  }

  Future<void> open(WidgetTester t, String pin) async {
    await t.enterText(_pinField, pin);
    await t.tap(_unlock);
    await _until(t, _balance);
  }

  group('the wallet locks', () {
    for (final MapEntry(key: name, value: pin) in _pins.entries) {
      testWidgets('when the app leaves the screen ($name PIN)', (t) async {
        await start(t, _unlock);
        await open(t, pin);
        _to(t, _leave);
        _to(t, _return);
        await t.pumpAndSettle();
        expect(_balance, findsNothing);
        expect(_unlock, findsOneWidget);
        expect(find.byKey(const Key('wrongPin')), findsNothing);
      });

      testWidgets('after 2 minutes without a touch ($name PIN)', (t) async {
        await start(t, _unlock);
        await open(t, pin);
        await t.tap(_balance);
        await t.pump(idleLock - const Duration(seconds: 1));
        expect(_balance, findsOneWidget);
        await t.tap(_balance); // a touch starts the time again
        await t.pump(idleLock - const Duration(seconds: 1));
        expect(_balance, findsOneWidget);
        await t.pump(const Duration(seconds: 1));
        await t.pump();
        expect(_balance, findsNothing);
        expect(_unlock, findsOneWidget);
      });

      testWidgets('and drops an unlock that was still running ($name PIN)', (
        t,
      ) async {
        await start(t, _unlock);
        await t.enterText(_pinField, pin);
        await t.tap(_unlock);
        await t.pump();
        expect(find.text('Checking…'), findsOneWidget);
        _to(t, _leave);
        _to(t, _return);
        await _until(t, find.text('Unlock'));
        expect(_balance, findsNothing);
        expect(find.byKey(const Key('wrongPin')), findsNothing);
        expect(find.byKey(const Key('unlockFailed')), findsNothing);
        await open(t, _pins['duress']!);
      });
    }

    testWidgets('but not for a system dialog', (t) async {
      await start(t, _unlock);
      await open(t, _pins['real']!);
      _to(t, [AppLifecycleState.inactive, AppLifecycleState.resumed]);
      await t.pumpAndSettle();
      expect(_balance, findsOneWidget);
    });

    testWidgets('and closes open menus and dialogs', (t) async {
      await start(t, _unlock);
      await t.tap(find.byKey(const Key('menu')));
      await t.pumpAndSettle();
      _to(t, _leave);
      _to(t, _return);
      await t.pumpAndSettle();
      expect(find.text('Reset demo'), findsNothing);

      await t.tap(find.byKey(const Key('menu')));
      await t.pumpAndSettle();
      await t.tap(find.text('Reset demo'));
      await t.pumpAndSettle();
      expect(find.byType(AlertDialog), findsOneWidget);
      _to(t, _leave);
      _to(t, _return);
      await t.pumpAndSettle();
      expect(find.byType(AlertDialog), findsNothing);
      expect(vault.existsSync(), isTrue);
    });
  });

  group('a typed PIN', () {
    Future<void> undo(WidgetTester t) async {
      await t.tap(_pinField);
      await t.pump(const Duration(seconds: 1));
      await t.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
      await t.sendKeyEvent(LogicalKeyboardKey.keyZ);
      await t.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      await t.pump(const Duration(seconds: 1));
    }

    Future<void> type(WidgetTester t) async {
      await t.enterText(_pinField, '4829');
      await t.pump(const Duration(seconds: 1)); // the undo history is throttled
      await t.enterText(_pinField, _pins['real']!);
      await t.pump(const Duration(seconds: 1));
    }

    testWidgets('is gone when the app comes back, also with undo', (t) async {
      await start(t, _unlock);
      await type(t);
      _to(t, _leave);
      _to(t, _return);
      await t.pumpAndSettle();
      expect(_typed(t), isEmpty);
      await undo(t);
      expect(_typed(t), isEmpty);
    });

    testWidgets('does not come back with undo after an attempt', (t) async {
      await start(t, _unlock);
      await type(t);
      await t.enterText(_pinField, '999999');
      await t.pump(const Duration(seconds: 1));
      await t.tap(_unlock);
      await _until(t, find.byKey(const Key('wrongPin')));
      await undo(t);
      expect(_typed(t), isEmpty);
    });

    testWidgets('does not come back with undo after erasing it', (t) async {
      await start(t, _unlock);
      await type(t);
      await t.enterText(_pinField, '');
      await t.pump(const Duration(seconds: 1));
      // The keyboard stays: the next digits go into the new field.
      await t.pumpAndSettle();
      expect(t.testTextInput.isVisible, isTrue);
      await undo(t);
      expect(_typed(t), isEmpty);
      await open(t, _pins['real']!);
    });
  });

  group('the device key', () {
    // The platform creates a key only while the file at this path does not exist.
    void everyCallNamesTheVault() {
      final keyCalls = calls.where((c) => c.method == 'deviceSecret');
      expect(keyCalls, isNotEmpty);
      for (final c in keyCalls) {
        expect(c.arguments, vault.path);
      }
    }

    testWidgets('is asked for with the path of the vault', (t) async {
      await start(t, _unlock);
      await open(t, _pins['real']!);
      everyCallNamesTheVault();
      expect(calls.where((c) => c.method == 'deviceSecret'), hasLength(2));
    });

    testWidgets('is asked for in the same way when there is no vault', (
      t,
    ) async {
      vault.deleteSync();
      await start(t, find.byKey(const Key('create')));
      everyCallNamesTheVault();
    });

    testWidgets('is not touched while a setup is unfinished', (t) async {
      vault.renameSync('${vault.path}.new');
      await start(t, find.text('Discard unfinished setup'));
      expect(calls.where((c) => c.method == 'deviceSecret'), isEmpty);
    });

    testWidgets('error that may pass offers a retry and no reset', (t) async {
      secret = (_) => throw PlatformException(code: 'device_secret');
      await start(t, find.byKey(const Key('retry')));
      expect(find.textContaining('restart the phone'), findsOneWidget);
      expect(find.text('Reset demo'), findsNothing);
      expect(vault.existsSync(), isTrue);
      secret = (_) => _secret(7);
      await t.tap(find.byKey(const Key('retry')));
      await _until(t, _unlock);
      await open(t, _pins['real']!);
      everyCallNamesTheVault();
    });

    testWidgets('lost for good is said as such, at start and on unlock', (
      t,
    ) async {
      secret = (_) => throw PlatformException(code: 'device_secret_missing');
      await start(t, find.byKey(const Key('keyLost')));
      expect(vault.existsSync(), isTrue);
      secret = (_) => _secret(7);
      await t.tap(find.byKey(const Key('tryAgain')));
      await _until(t, _unlock);
      secret = (_) => throw PlatformException(code: 'device_secret_missing');
      await t.enterText(_pinField, _pins['real']!);
      await t.tap(_unlock);
      await _until(t, find.byKey(const Key('keyLost')));
      expect(vault.existsSync(), isTrue);
    });

    testWidgets('of an earlier recipe is reported before a PIN is asked for', (
      t,
    ) async {
      secret = (_) => throw PlatformException(code: 'device_secret_outdated');
      await start(t, find.byKey(const Key('keyOutdated')));
      expect(_pinField, findsNothing);
      expect(find.byKey(const Key('tryAgain')), findsNothing);
      expect(find.text('Reset demo'), findsOneWidget);
      expect(vault.existsSync(), isTrue);
      everyCallNamesTheVault();
    });

    testWidgets('is deleted by a reset, after the vault', (t) async {
      final existed = <bool>[];
      await start(t, _unlock);
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (
        call,
      ) async {
        if (call.method == 'deleteDeviceSecret') {
          existed.add(vault.existsSync());
        }
        return null;
      });
      await t.tap(find.byKey(const Key('menu')));
      await t.pumpAndSettle();
      await t.tap(find.text('Reset demo'));
      await t.pumpAndSettle();
      expect(vault.existsSync(), isTrue, reason: 'asks first');
      await t.tap(find.byKey(const Key('confirmReset')));
      await _until(t, find.byKey(const Key('create')));
      expect(existed, [false]);
    });
  });

  testWidgets(
    'an unreadable vault offers a retry first and asks before a reset',
    (t) async {
      await start(t, _unlock);
      secret = (_) => _secret(8);
      await t.enterText(_pinField, _pins['real']!);
      await t.tap(_unlock);
      await _until(t, find.byKey(const Key('unreadable')));
      expect(find.textContaining('Nothing has been deleted.'), findsOneWidget);
      await t.tap(find.text('Reset demo'));
      await t.pumpAndSettle();
      expect(vault.existsSync(), isTrue);
      await t.tap(find.text('Cancel'));
      await t.pumpAndSettle();
      expect(vault.existsSync(), isTrue);
      secret = (_) => _secret(7);
      await t.tap(find.byKey(const Key('tryAgain')));
      await t.pumpAndSettle();
      await open(t, _pins['real']!);
    },
  );

  // The platform's answers are held back, so that a retry, a reset and a lock happen at a known point of a load.
  group('a load that has been overtaken', () {
    final tryAgain = find.byKey(const Key('tryAgain'));
    final keyLost = find.byKey(const Key('keyLost'));
    final create = find.byKey(const Key('create'));
    int keyCalls() => calls.where((c) => c.method == 'deviceSecret').length;

    Future<void> startWithoutKey(WidgetTester t) async {
      secret = (_) => throw PlatformException(code: deviceSecretMissing);
      await start(t, keyLost);
    }

    /// Taps "Try again" and returns the answer that the platform still owes to that load.
    Future<Completer<Uint8List>> retry(WidgetTester t) async {
      final answer = Completer<Uint8List>();
      final before = keyCalls();
      secret = (_) => answer.future;
      await t.tap(tryAgain);
      await t.pump();
      expect(keyCalls(), before + 1);
      return answer;
    }

    Future<void> reset(WidgetTester t) async {
      await t.tap(find.text('Reset demo'));
      await t.pumpAndSettle();
      await t.tap(find.byKey(const Key('confirmReset')));
      await t.pumpAndSettle();
    }

    final lateAnswers = <String, void Function(Completer<Uint8List>)>{
      'the key': (c) => c.complete(_secret(7)),
      'a lost key': (c) =>
          c.completeError(PlatformException(code: deviceSecretMissing)),
      'an error that may pass': (c) =>
          c.completeError(PlatformException(code: 'device_secret')),
    };

    for (final MapEntry(key: name, value: answer) in lateAnswers.entries) {
      testWidgets('by a reset shows nothing when it gets $name', (t) async {
        await startWithoutKey(t);
        final load = await retry(t);
        await reset(t);
        expect(create, findsOneWidget);
        answer(load);
        await t.pumpAndSettle();
        expect(create, findsOneWidget);
        expect(vault.existsSync(), isFalse);
      });
    }

    for (final name in ['a lost key', 'an error that may pass']) {
      testWidgets('by a newer load shows nothing when it gets $name', (
        t,
      ) async {
        await startWithoutKey(t);
        final older = await retry(t);
        final newer = await retry(t);
        newer.complete(_secret(7));
        await t.pumpAndSettle();
        expect(_unlock, findsOneWidget);
        lateAnswers[name]!(older);
        await t.pumpAndSettle();
        expect(_unlock, findsOneWidget);
        await open(t, _pins['real']!);
      });
    }

    testWidgets('cannot be started while a reset runs', (t) async {
      await startWithoutKey(t);
      final deleted = Completer<void>();
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(_channel, (
        call,
      ) async {
        calls.add(call);
        if (call.method == 'deleteDeviceSecret') await deleted.future;
        return call.method == 'deviceSecret' ? secret(call) : null;
      });
      await reset(t);
      expect(vault.existsSync(), isFalse, reason: 'the reset is half done');
      final before = keyCalls();
      secret = (_) => throw PlatformException(code: 'device_secret');
      await t.tap(tryAgain);
      await t.pumpAndSettle();
      expect(keyCalls(), before);
      expect(create, findsNothing);
      deleted.complete();
      await t.pumpAndSettle();
      expect(create, findsOneWidget);
    });
  });

  testWidgets('a setup that finishes while the app is hidden opens no wallet', (
    t,
  ) async {
    vault.deleteSync();
    await start(t, find.byKey(const Key('create')));
    await fillSetup(t);
    await t.ensureVisible(find.byKey(const Key('create')));
    final key = Completer<Uint8List>();
    secret = (_) => key.future;
    await t.tap(find.byKey(const Key('create')));
    await t.pump();
    _to(t, _leave);
    await t.pump(); // the frame that the lock forces
    secret = (_) => _secret(7);
    key.complete(_secret(7));
    // No further frame is drawn while hidden: the pending rebuild shows that the setup has finished.
    final root = t.element(find.byType(Root));
    await t.runAsync(() async {
      for (var i = 0; i < 1000 && !root.dirty; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
        await t.pump();
      }
    });
    expect(root.dirty, isTrue);
    expect(vault.existsSync(), isTrue);
    _to(t, _return);
    await t.pumpAndSettle();
    expect(_unlock, findsOneWidget);
    expect(_balance, findsNothing);
    await open(t, demoSetup['realPin']!);
  });

  testWidgets('setup leaves every file that an unlock uses', (t) async {
    final files = Directory('${dir.path}/files/s');
    for (final f in files.listSync()) {
      f.deleteSync();
    }
    List<String> names() =>
        [for (final f in files.listSync()) f.uri.pathSegments.last]..sort();
    await start(t, find.byKey(const Key('create')));
    await fillSetup(t);
    await t.ensureVisible(find.byKey(const Key('create')));
    await t.tap(find.byKey(const Key('create')));
    await _until(t, _unlock);
    expect(names(), ['c7', 'c7.lock']);
    await open(t, demoSetup['realPin']!);
    expect(names(), ['c7', 'c7.lock']);
  });

  testWidgets('the PIN scenario of the integration test passes', (t) async {
    await start(t, _unlock);
    final report = await t.runAsync(
      () => runPinScenario(
        realPin: _pins['real']!,
        duressPin: _pins['duress']!,
        panicPin: _pins['panic']!,
        unlock: (pin) => unlockAndDescribe(t, pin),
        lock: () => lockWallet(t),
        restart: () => restartApp(t),
        persistentState: appState,
        ignoreStateKeys: systemStateKeys,
      ),
    );
    expect(report!.passed, isTrue, reason: report.format());
    expect(report.steps, hasLength(16));
  });
}
