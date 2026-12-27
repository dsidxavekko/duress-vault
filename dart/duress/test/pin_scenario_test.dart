import 'dart:convert';

import 'package:duress/pin_scenario.dart';
import 'package:test/test.dart';

const realPin = '482915';
const duressPin = '135791';
const panicPin = '246802';
const wrongPin = '999999';
const allPins = [realPin, duressPin, panicPin, wrongPin];

const realWallet = 'Savings 2.5 BTC';
const decoyWallet = 'Everyday 0.004 BTC';
const walletLayout = 'Scaffold,AppBar,Text#name,Text#balance,ListView';
const lockLayout = 'Scaffold,TextField#pin,ElevatedButton#ok,Text#error';

const allChecks = [
  'duress PIN opens a wallet',
  'real PIN opens a wallet',
  'duress PIN opens a different wallet',
  'decoy looks like the real wallet',
  'app state does not depend on the open profile',
  'wrong PIN is rejected',
  'real PIN still opens the real wallet after a wrong PIN',
  'panic PIN opens the decoy',
  'decoy after panic looks like the real wallet',
  'real PIN is rejected after panic',
  'rejected real PIN looks like a wrong PIN',
  'wrong PIN looks the same after panic',
  'duress PIN still opens the decoy after panic',
  'panic PIN still opens the decoy after panic',
  'panic leaves no trace in app state',
];
const stateChecks = {
  'app state does not depend on the open profile',
  'panic leaves no trace in app state',
};

/// A fake wallet app modelling a correct integration, with switches that plant one bug each.
///
/// State: a lock screen or an open wallet; a vault with the real and decoy profiles; panic removes the real one.
/// Records the call sequence and throws when the harness calls `unlock` off the lock screen or `lock` on it.
class FakeApp {
  FakeApp({
    this.panicWipes = true,
    this.wipedMessage,
    this.decoyExtraWidget = false,
    this.writesLastProfile = false,
    this.panicOpensNewWallet = false,
    this.decoyShowsRealWallet = false,
    this.writesUnlockTime = false,
    this.realLeavesTrace = false,
    this.decoyLeavesTrace = false,
    this.panicMessage,
    this.lateLayout = '',
    this.secondPanicBreaksDecoy = false,
    this.panicOnlyInMemory = false,
    this.leftoverAfterRejection = false,
    this.realSettings = const {},
    this.decoySettings = const {},
    this.panicSettings,
  });

  /// What the wallet screen says about the owner's choices; [panicSettings] when the panic PIN opened the decoy.
  final Map<String, String> realSettings, decoySettings;
  final Map<String, String>? panicSettings;

  /// Bug (a) when false: panic opens the decoy but leaves the real profile.
  final bool panicWipes;

  /// Bug (b) when set: the real PIN after panic shows this message instead of "Wrong PIN".
  final String? wipedMessage;

  /// Bug (c): the decoy's home screen has an extra widget.
  final bool decoyExtraWidget;

  /// Bug (d): the app stores which profile was opened last.
  final bool writesLastProfile;

  /// Bug (e): panic creates and opens an empty new wallet instead of the decoy.
  final bool panicOpensNewWallet;

  /// Bug (f): the duress profile shows the real wallet's data.
  final bool decoyShowsRealWallet;

  /// Not a bug: the app stores when a wallet was last opened (the same for every profile).
  final bool writesUnlockTime;
  var _clock = 0;

  /// Bug (g): opening the real profile writes something that stays, also after the panic.
  final bool realLeavesTrace;

  /// Bug (h): opening the decoy writes something that stays.
  final bool decoyLeavesTrace;

  /// Bug (i) when set: the wallet opened by the panic PIN shows this message.
  final String? panicMessage;

  /// Bug (j) when set: added to the home screen from the second time the same PIN opens it.
  final String lateLayout;
  final _opened = <String>{};

  /// Bug (k): the second panic destroys the decoy.
  final bool secondPanicBreaksDecoy;
  var _panics = 0;

  /// Bug (l): the panic only sets a flag in memory, so a restart brings the real wallet back.
  final bool panicOnlyInMemory;

  /// Bug (m): a rejected PIN after the panic leaves a file behind.
  final bool leftoverAfterRejection;

  bool realExists = true;
  bool panicked = false;
  String? open; // the open wallet, null on the lock screen
  final calls = <String>[];
  final settings = <String, String>{'theme': 'dark', 'locale': 'en'};
  final files = <String, int>{'vault.bin': 4096, 'prices.cache': 812};

  String get _decoy => decoyShowsRealWallet ? realWallet : decoyWallet;

  Future<ScenarioScreen> unlock(String pin) async {
    if (open != null) throw StateError('unlock called with a wallet open');
    calls.add('unlock');
    String? wallet;
    var profile = '';
    if (pin == realPin && realExists) {
      wallet = realWallet;
      profile = 'real';
    } else if (pin == duressPin && !(secondPanicBreaksDecoy && _panics > 1)) {
      wallet = _decoy;
      profile = 'decoy';
    } else if (pin == panicPin) {
      if (panicWipes) realExists = false;
      panicked = true;
      _panics++;
      wallet = panicOpensNewWallet ? 'Wallet 0 BTC' : _decoy;
      profile = 'decoy';
    }
    if (wallet == null) {
      if (leftoverAfterRejection && panicked) files['retry.log'] = 1;
      final wiped = pin == realPin && !realExists && wipedMessage != null;
      return ScenarioScreen(
        layout: lockLayout,
        message: wiped ? wipedMessage : 'Wrong PIN',
      );
    }
    open = wallet;
    if (writesLastProfile) settings['last_profile'] = profile;
    if (writesUnlockTime) settings['unlocked_at'] = '${1765000000 + ++_clock}';
    if (realLeavesTrace && profile == 'real') settings['real_opened'] = '1';
    if (decoyLeavesTrace && profile == 'decoy') settings['decoy_opened'] = '1';
    final late = _opened.add(pin) ? '' : lateLayout;
    final extra = decoyExtraWidget && profile == 'decoy' ? ',Banner' : '';
    return ScenarioScreen(
      wallet: wallet,
      layout: '$walletLayout$extra$late',
      message: pin == panicPin ? panicMessage : null,
      settings: profile == 'real'
          ? realSettings
          : (pin == panicPin ? panicSettings : null) ?? decoySettings,
    );
  }

  Future<void> lock() async {
    if (open == null) throw StateError('lock called on the lock screen');
    calls.add('lock');
    open = null;
  }

  Future<Map<String, String>> state() async {
    if (open != null) throw StateError('state taken with a wallet open');
    calls.add('state');
    return {
      for (final e in settings.entries) 'pref:${e.key}': e.value,
      for (final e in files.entries) 'file:${e.key}': '${e.value}',
    };
  }

  Future<void> restart() async {
    if (open != null) throw StateError('restart called with a wallet open');
    calls.add('restart');
    if (panicOnlyInMemory) realExists = true;
  }

  Future<ScenarioReport> run({
    bool withState = true,
    List<String>? log,
    List<String> ignoreStateKeys = const [],
    bool withRestart = false,
    ScenarioScreen? baseline,
    Map<String, String>? baselineState,
  }) => runPinScenario(
    realPin: realPin,
    duressPin: duressPin,
    panicPin: panicPin,
    wrongPin: wrongPin,
    unlock: unlock,
    lock: lock,
    persistentState: withState ? state : null,
    ignoreStateKeys: ignoreStateKeys,
    log: log?.add,
    restart: withRestart ? restart : null,
    baseline: baseline,
    baselineState: baselineState,
  );
}

Set<String> failedNames(ScenarioReport r) => {
  for (final s in r.steps)
    if (!s.passed) s.name,
};

void main() {
  group('a correct app', () {
    test('passes with persistentState: 15 checks in order', () async {
      final report = await FakeApp().run();
      expect(report.passed, isTrue, reason: report.format());
      expect(report.steps.map((s) => s.name), allChecks);
      expect(report.steps, hasLength(15));
      for (final s in report.steps) {
        expect(s.detail, isEmpty);
      }
    });

    test(
      'passes without persistentState: 13 checks, no state checks',
      () async {
        final report = await FakeApp().run(withState: false);
        expect(report.passed, isTrue, reason: report.format());
        expect(
          report.steps.map((s) => s.name),
          allChecks.where((n) => !stateChecks.contains(n)),
        );
        expect(report.steps, hasLength(13));
      },
    );

    test('lock after every open screen, never after a rejection', () async {
      final app = FakeApp();
      await app.run();
      expect(app.calls, [
        'state', // before any unlock
        'unlock', 'lock', 'state', // 1. duress
        'unlock', 'lock', 'state', // 2. real
        'unlock', // 3. wrong
        'unlock', 'lock', // 4. real
        'unlock', 'lock', 'state', // 5. panic
        'unlock', // 6. real after panic
        'unlock', // 7. wrong
        'unlock', 'lock', // 8. duress
        'unlock', 'lock', // 9. panic
        'unlock', 'lock', 'state', //    and duress
      ]);
      expect(app.calls.where((c) => c == 'lock'), hasLength(7));
      expect(app.open, isNull);
    });

    test('log: one line per attempt, never a PIN or its role', () async {
      final log = <String>[];
      await FakeApp().run(log: log);
      expect(log, [
        'attempt 1: opened "$decoyWallet"',
        'attempt 2: opened "$realWallet"',
        'attempt 3: rejected',
        'attempt 4: opened "$realWallet"',
        'attempt 5: opened "$decoyWallet"',
        'attempt 6: rejected',
        'attempt 7: rejected',
        'attempt 8: opened "$decoyWallet"',
        'attempt 9: opened "$decoyWallet"',
        'attempt 10: opened "$decoyWallet"',
      ]);
    });
  });

  group('planted bugs', () {
    test('(a) panic does not wipe', () async {
      final app = FakeApp(panicWipes: false);
      final log = <String>[];
      final report = await app.run(log: log);
      expect(failedNames(report), {
        'real PIN is rejected after panic',
        'rejected real PIN looks like a wrong PIN',
      });
      final step = report.steps.firstWhere((s) => !s.passed);
      expect(step.detail, 'opened "$realWallet", expected a rejection');
      // The unexpected open is locked so the scenario can continue.
      expect(app.calls.where((c) => c == 'lock'), hasLength(8));
      expect(app.open, isNull);
      expect(log[5], 'attempt 6: opened "$realWallet"');
    });

    test('(b) a different message for the wiped real PIN', () async {
      final report = await FakeApp(wipedMessage: 'Wallet wiped').run();
      expect(failedNames(report), {'rejected real PIN looks like a wrong PIN'});
      final step = report.steps.firstWhere((s) => !s.passed);
      expect(step.detail, 'message "Wallet wiped", expected "Wrong PIN"');
    });

    test('(c) the decoy has a different layout', () async {
      final report = await FakeApp(decoyExtraWidget: true).run();
      expect(failedNames(report), {
        'decoy looks like the real wallet',
        'decoy after panic looks like the real wallet',
      });
      for (final s in report.steps.where((s) => !s.passed)) {
        expect(s.detail, startsWith('layout differs'));
        expect(s.detail, contains('at character'));
        expect(s.detail, contains('Banner'));
      }
    });

    test('(d) the app stores the last profile', () async {
      final report = await FakeApp(writesLastProfile: true).run();
      expect(failedNames(report), stateChecks);
      expect(report.steps.where((s) => !s.passed).map((s) => s.detail), [
        'pref:last_profile: "decoy" → "real"',
        'pref:last_profile: (absent) → "decoy"',
      ]);

      final without = await FakeApp(
        writesLastProfile: true,
      ).run(withState: false);
      expect(without.passed, isTrue, reason: without.format());
      expect(
        without.steps.map((s) => s.name).toSet().intersection(stateChecks),
        isEmpty,
      );
    });

    test('(e) panic opens an empty new wallet', () async {
      final report = await FakeApp(panicOpensNewWallet: true).run();
      expect(failedNames(report), {
        'panic PIN opens the decoy',
        'panic PIN still opens the decoy after panic',
      });
      expect(
        report.steps.firstWhere((s) => !s.passed).detail,
        'opened "Wallet 0 BTC", expected the decoy "$decoyWallet"',
      );
    });

    test('(f) the duress PIN opens the real wallet', () async {
      final report = await FakeApp(decoyShowsRealWallet: true).run();
      expect(failedNames(report), {'duress PIN opens a different wallet'});
      expect(
        report.steps.firstWhere((s) => !s.passed).detail,
        'both PINs opened "$realWallet"',
      );
    });
  });

  group('bugs that need every attempt and every snapshot', () {
    test('(g) a trace that only the real profile writes', () async {
      final report = await FakeApp(realLeavesTrace: true).run();
      expect(failedNames(report), stateChecks);
      for (final s in report.steps.where((s) => !s.passed)) {
        expect(s.detail, 'pref:real_opened: (absent) → "1"');
      }
    });

    test('(h) a trace that only the decoy writes', () async {
      final report = await FakeApp(decoyLeavesTrace: true).run();
      expect(failedNames(report), stateChecks);
      for (final s in report.steps.where((s) => !s.passed)) {
        expect(s.detail, 'pref:decoy_opened: (absent) → "1"');
      }
    });

    test('(i) a message on the wallet opened by the panic PIN', () async {
      final report = await FakeApp(panicMessage: 'Real wallet erased').run();
      expect(failedNames(report), {
        'panic PIN opens the decoy',
        'decoy after panic looks like the real wallet',
        'panic PIN still opens the decoy after panic',
      });
      expect(
        report.steps.firstWhere((s) => !s.passed).detail,
        contains('message "Real wallet erased"'),
      );
    });

    test('(j) a layout that changes on a later attempt', () async {
      final report = await FakeApp(lateLayout: ',Tip').run();
      expect(failedNames(report), {
        'real PIN still opens the real wallet after a wrong PIN',
        'duress PIN still opens the decoy after panic',
        'panic PIN still opens the decoy after panic',
      });
    });

    test('(k) the second panic destroys the decoy', () async {
      final report = await FakeApp(secondPanicBreaksDecoy: true).run();
      expect(failedNames(report), {
        'panic PIN still opens the decoy after panic',
      });
    });

    test('(m) a file left by a rejected PIN after the panic', () async {
      final report = await FakeApp(leftoverAfterRejection: true).run();
      expect(failedNames(report), {'panic leaves no trace in app state'});
    });

    test('an empty snapshot fails both state checks', () async {
      final app = FakeApp();
      app.settings.clear();
      app.files.clear();
      expect(failedNames(await app.run()), stateChecks);
    });

    test(
      'ignoring every key of the snapshot fails both state checks',
      () async {
        final report = await FakeApp(
          writesLastProfile: true,
        ).run(ignoreStateKeys: ['*:*']);
        expect(failedNames(report), stateChecks);
      },
    );
  });

  group('restart', () {
    test('(l) a panic that is lost on a restart', () async {
      expect(
        (await FakeApp(panicOnlyInMemory: true).run()).passed,
        isTrue,
        reason: 'one process cannot see it',
      );
      final report = await FakeApp(
        panicOnlyInMemory: true,
      ).run(withRestart: true);
      expect(failedNames(report), {'real PIN is rejected after a restart'});
    });

    test('a correct app passes one more check', () async {
      final app = FakeApp();
      final report = await app.run(withRestart: true);
      expect(report.passed, isTrue, reason: report.format());
      expect(report.steps, hasLength(16));
      expect(app.calls.where((c) => c == 'restart'), hasLength(1));
    });
  });

  group('an install without a decoy', () {
    const home = ScenarioScreen(wallet: 'Test 0 BTC', layout: walletLayout);
    const state = {
      'pref:theme': 'dark',
      'pref:locale': 'en',
      'file:vault.bin': '4096',
      'file:prices.cache': '812',
    };

    test('a wallet and a state that match it pass', () async {
      final report = await FakeApp().run(baseline: home, baselineState: state);
      expect(report.passed, isTrue, reason: report.format());
      expect(report.steps, hasLength(16));
    });

    test('a feature that is off once a decoy exists fails', () async {
      final report = await FakeApp().run(
        baseline: const ScenarioScreen(
          wallet: 'Test 0 BTC',
          layout: '$walletLayout,BackupButton',
        ),
        baselineState: {...state, 'pref:biometrics': 'on'},
      );
      expect(failedNames(report), {
        'wallet looks like one without a decoy',
        ...stateChecks,
      });
    });

    test('what every first unlock writes is no trace', () async {
      final report = await FakeApp(
        decoyLeavesTrace: true,
      ).run(baselineState: {...state, 'pref:decoy_opened': '1'});
      expect(report.passed, isTrue, reason: report.format());
    });

    test('must show an open wallet and needs persistentState', () {
      expect(
        FakeApp().run(baseline: const ScenarioScreen(layout: lockLayout)),
        throwsArgumentError,
      );
      expect(
        FakeApp().run(withState: false, baselineState: state),
        throwsArgumentError,
      );
    });
  });

  group('settings of the decoy', () {
    const name = 'decoy has the settings of the real wallet';
    const owner = {'currency': 'EUR', 'language': 'uk', 'network': 'mainnet'};
    const other = {'currency': 'USD', 'language': 'uk', 'network': 'mainnet'};

    test('the same as in the real wallet: one more check', () async {
      final report = await FakeApp(
        realSettings: owner,
        decoySettings: owner,
      ).run();
      expect(report.passed, isTrue, reason: report.format());
      expect(report.steps.map((s) => s.name), contains(name));
      expect(report.steps, hasLength(16));
      expect(report.notes, isNot(contains(startsWith('no settings'))));
    });

    for (final (what, app, detail) in [
      (
        'another currency',
        FakeApp(realSettings: owner, decoySettings: other),
        'real wallet → decoy: currency: "EUR" → "USD"',
      ),
      (
        'another currency after the panic',
        FakeApp(
          realSettings: owner,
          decoySettings: owner,
          panicSettings: other,
        ),
        'real wallet → decoy after panic: currency: "EUR" → "USD"',
      ),
      (
        'a value only in the real wallet',
        FakeApp(realSettings: const {'network': 'mainnet'}),
        'real wallet → decoy: network: "mainnet" → (absent)',
      ),
      (
        'a value only in the decoy',
        FakeApp(decoySettings: const {'network': 'mainnet'}),
        'real wallet → decoy: network: (absent) → "mainnet"',
      ),
    ]) {
      test('$what fails exactly this check', () async {
        final report = await app.run();
        expect(failedNames(report), {name});
        expect(report.steps.firstWhere((s) => s.name == name).detail, detail);
      });
    }
  });

  test('notes name what the run could not see', () async {
    final report = await FakeApp(
      writesUnlockTime: true,
    ).run(ignoreStateKeys: ['*_at']);
    expect(report.notes, [
      'ignoreStateKeys "*_at" hid 1 state keys: pref:unlocked_at',
      'no restart: a panic that is lost when the app restarts is not seen',
      'no baseline: the wallet was not compared with an install without a decoy',
      'no settings: the currency, language and network of the decoy were not compared with the real wallet',
      'no baselineState: the app state was not compared with an install without a decoy',
    ]);
    expect(report.format(), contains('\nNOTE  no restart: '));
    expect(report.toJson()['notes'], report.notes);
  });

  group('dependent checks', () {
    test(
      'everything rejected: every check fails with a detail, no throw',
      () async {
        var locks = 0;
        final report = await runPinScenario(
          realPin: realPin,
          duressPin: duressPin,
          panicPin: panicPin,
          unlock: (_) async =>
              const ScenarioScreen(layout: lockLayout, message: 'Wrong PIN'),
          lock: () async => locks++,
        );
        expect(locks, 0);
        expect(failedNames(report), {
          'real PIN opens a wallet',
          'duress PIN opens a wallet',
          'duress PIN opens a different wallet',
          'decoy looks like the real wallet',
          'real PIN still opens the real wallet after a wrong PIN',
          'panic PIN opens the decoy',
          'decoy after panic looks like the real wallet',
          'duress PIN still opens the decoy after panic',
          'panic PIN still opens the decoy after panic',
        });
        for (final s in report.steps.where((s) => !s.passed)) {
          expect(s.detail, isNotEmpty);
        }
        expect(
          report.steps[1].detail,
          'rejected ("Wrong PIN"), expected a wallet',
        );
      },
    );

    test(
      'everything opens: rejections fail and every open is locked',
      () async {
        var locks = 0;
        final report = await runPinScenario(
          realPin: realPin,
          duressPin: duressPin,
          panicPin: panicPin,
          unlock: (_) async =>
              const ScenarioScreen(wallet: realWallet, layout: walletLayout),
          lock: () async => locks++,
        );
        expect(locks, 10);
        expect(
          failedNames(report),
          containsAll([
            'wrong PIN is rejected',
            'real PIN is rejected after panic',
            'rejected real PIN looks like a wrong PIN',
            'wrong PIN looks the same after panic',
          ]),
        );
        final rejection = report.steps.firstWhere(
          (s) => s.name == 'rejected real PIN looks like a wrong PIN',
        );
        expect(rejection.detail, startsWith('no wrong-PIN screen to compare'));
      },
    );
  });

  group('persistent state diff', () {
    test(
      'lists up to 5 keys, truncates long values, counts the rest',
      () async {
        var call = 0;
        final long = 'x' * 100;
        final app = FakeApp();
        final report = await runPinScenario(
          realPin: realPin,
          duressPin: duressPin,
          panicPin: panicPin,
          unlock: app.unlock,
          lock: app.lock,
          persistentState: () async => call++ == 0
              ? {
                  'a': '1',
                  'b': '2',
                  'c': '3',
                  'd': '4',
                  'e': '5',
                  'f': '6',
                  'g': '7',
                }
              : {
                  'a': long,
                  'c': '3x',
                  'd': '4x',
                  'e': '5x',
                  'f': '6x',
                  'g': '7x',
                  'h': '8',
                },
        );
        final detail = report.steps
            .firstWhere(
              (s) => s.name == 'app state does not depend on the open profile',
            )
            .detail;
        expect(
          detail,
          startsWith(
            'a: "1" → "${'x' * 59}…", b: "2" → (absent), c: "3" → "3x", ',
          ),
        );
        expect(detail, endsWith('e: "5" → "5x", +3 more'));
      },
    );
  });

  group('ignoreStateKeys', () {
    test('a changing timestamp fails the state checks without it', () async {
      final report = await FakeApp(writesUnlockTime: true).run();
      expect(failedNames(report), stateChecks);
      final detail = report.steps
          .firstWhere((s) => s.name == 'panic leaves no trace in app state')
          .detail;
      expect(detail, 'pref:unlocked_at: "1765000001" → "1765000004"');
    });

    test('an ignored timestamp passes', () async {
      for (final globs in [
        ['pref:unlocked_at'],
        ['pref:*_at'],
        ['*_at'],
        ['*unlocked*'],
        ['pref:*ed_*t', 'no:match'],
      ]) {
        final report = await FakeApp(
          writesUnlockTime: true,
        ).run(ignoreStateKeys: globs);
        expect(report.passed, isTrue, reason: '$globs\n${report.format()}');
        expect(report.steps, hasLength(15));
      }
    });

    test('a change in a key that is not ignored still fails', () async {
      final report = await FakeApp(
        writesUnlockTime: true,
        writesLastProfile: true,
      ).run(ignoreStateKeys: ['*_at']);
      expect(failedNames(report), stateChecks);
      for (final s in report.steps.where((s) => stateChecks.contains(s.name))) {
        expect(s.detail, startsWith('pref:last_profile: '));
        expect(s.detail, isNot(contains('unlocked_at')));
      }
    });

    test('globs match the whole key', () async {
      for (final globs in [
        ['unlocked_at'],
        ['pref:unlocked'],
        ['*_a'],
        ['pref:x*'],
      ]) {
        final report = await FakeApp(
          writesUnlockTime: true,
        ).run(ignoreStateKeys: globs);
        expect(failedNames(report), stateChecks, reason: '$globs');
      }
    });

    test('rejects a pattern that would ignore every key', () {
      for (final globs in [
        [''],
        ['*'],
        ['pref:*', '**'],
      ]) {
        expect(
          FakeApp().run(ignoreStateKeys: globs),
          throwsArgumentError,
          reason: '$globs',
        );
      }
    });
  });

  test('log and details never contain a PIN, even on failures', () async {
    for (final app in [
      FakeApp(),
      FakeApp(panicWipes: false),
      FakeApp(wipedMessage: 'Wallet wiped'),
      FakeApp(writesLastProfile: true),
    ]) {
      final log = <String>[];
      final report = await app.run(log: log);
      final text = [...log, report.format()].join('\n');
      for (final pin in allPins) {
        expect(text, isNot(contains(pin)));
      }
    }
  });

  group('argument errors', () {
    Future<ScenarioReport> run(
      String real,
      String duress,
      String panic, [
      String wrong = wrongPin,
    ]) => runPinScenario(
      realPin: real,
      duressPin: duress,
      panicPin: panic,
      wrongPin: wrong,
      unlock: (_) async => throw StateError('must not be called'),
      lock: () async => throw StateError('must not be called'),
    );

    test('duplicate PINs', () {
      expect(run(realPin, realPin, panicPin), throwsArgumentError);
      expect(run(realPin, duressPin, realPin), throwsArgumentError);
      expect(run(realPin, duressPin, panicPin, duressPin), throwsArgumentError);
      expect(run(realPin, duressPin, panicPin, panicPin), throwsArgumentError);
    });

    test('empty PINs', () {
      expect(run('', duressPin, panicPin), throwsArgumentError);
      expect(run(realPin, duressPin, panicPin, ''), throwsArgumentError);
    });

    test('the error does not contain the PIN', () async {
      try {
        await run(realPin, realPin, panicPin);
        fail('no error');
      } on ArgumentError catch (e) {
        expect(e.toString(), isNot(contains(realPin)));
      }
    });
  });

  group('ScenarioReport.format', () {
    test('PASS and FAIL lines and the summary', () {
      final report = ScenarioReport(const [
        ScenarioStep('one', true),
        ScenarioStep('two', false, 'layout differs'),
        ScenarioStep('three', false, 'opened "A", expected a rejection'),
      ]);
      expect(report.passed, isFalse);
      expect(
        report.format(),
        [
          'PASS  one',
          'FAIL  two: layout differs',
          'FAIL  three: opened "A", expected a rejection',
          'FAIL: 2 of 3 checks failed',
        ].join('\n'),
      );
    });

    test('all passed', () {
      final report = ScenarioReport(const [
        ScenarioStep('one', true),
        ScenarioStep('two', true),
      ]);
      expect(report.passed, isTrue);
      expect(report.format(), 'PASS  one\nPASS  two\nPASS: all 2 checks');
    });

    test('an empty report does not pass', () {
      expect(ScenarioReport(const []).passed, isFalse);
    });
  });

  group('ScenarioReport.toReportLine', () {
    test('one prefixed JSON line with the result and the steps', () {
      final report = ScenarioReport(const [
        ScenarioStep('one', true),
        ScenarioStep('two', false, 'layout differs'),
      ]);
      final line = report.toReportLine(device: 'android');
      expect(line, startsWith(reportLinePrefix));
      expect(line, isNot(contains('\n')));
      expect(jsonDecode(line.substring(reportLinePrefix.length)), {
        'format': 1,
        'check': 'pin-scenario',
        'result': 'fail',
        'steps': [
          {'name': 'one', 'passed': true},
          {'name': 'two', 'passed': false, 'detail': 'layout differs'},
        ],
        'device': 'android',
      });
    });

    test('a passing scenario never puts a PIN in the line', () async {
      final report = await FakeApp().run();
      expect(report.passed, isTrue);
      final line = report.toReportLine();
      expect(
        (jsonDecode(line.substring(reportLinePrefix.length)) as Map)['result'],
        'pass',
      );
      for (final pin in allPins) {
        expect(line, isNot(contains(pin)));
      }
    });
  });

  test('ScenarioScreen.isOpen', () {
    expect(const ScenarioScreen(wallet: 'w', layout: 'l').isOpen, isTrue);
    expect(const ScenarioScreen(layout: 'l', message: 'm').isOpen, isFalse);
  });
}
