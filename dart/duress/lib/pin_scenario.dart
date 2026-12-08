/// End-to-end PIN scenario: does the app behave the same way, as seen on screen, for every PIN?
///
/// This is the third part of the integration checker (docs/ROADMAP.md, "Integration checker"). It complements the
/// static scan (`tools/duress-check`), which finds risky code patterns, and the timing check
/// (`package:duress/timing_check.dart`), which measures whether the unlock time reveals the PIN. This one drives a
/// fixed sequence of PIN attempts through the app's own UI and checks what an observer sees (docs/INTEGRATION.md §3,
/// "The same UI for every profile" and "After panic the app shows the decoy immediately"):
///
/// - the real PIN opens the real wallet and the duress PIN opens a different wallet that looks the same;
/// - a wrong PIN is rejected and does not disturb the real PIN;
/// - the panic PIN opens the decoy, after which the real PIN is rejected exactly like a wrong PIN;
/// - the duress and panic PINs still open the decoy after the panic;
/// - optionally, the app's persistent state outside the vault does not depend on the opened profile and keeps no
///   trace of the panic.
///
/// ## Usage
///
/// The app supplies two callbacks (and optionally a third) from its integration tests; the Flutter-specific parts
/// (entering the PIN, reading the widget tree) live there, so this library depends only on `dart:core` and
/// `dart:async` and also runs in plain `dart test`. A sketch for a Flutter integration test:
///
/// ```dart
/// import 'package:duress/pin_scenario.dart';
///
/// final report = await runPinScenario(
///   realPin: '482915',
///   duressPin: '135791',
///   panicPin: '246802',
///   // From the lock screen: enter the PIN, tap OK, wait for the wallet or the error, describe the screen.
///   unlock: (pin) async {
///     await tester.enterText(find.byKey(const Key('pin')), pin);
///     await tester.tap(find.byKey(const Key('ok')));
///     await tester.pumpAndSettle();
///     final home = find.byKey(const Key('home'));
///     return ScenarioScreen(
///       // Profile data: identifies which wallet is open.
///       wallet: home.evaluate().isEmpty ? null : '${textOf('wallet-name')} ${textOf('balance')}',
///       // No profile data: widget types (and keys) only, so the real wallet and a decoy compare equal.
///       layout: find.byType(Widget).evaluate().map((e) => e.widget.runtimeType).join(','),
///       message: errorTextOrNull(),
///     );
///   },
///   // From an open wallet back to the lock screen.
///   lock: () async { ... },
///   // Optional: persistent state outside the vault, taken on the lock screen.
///   persistentState: () async => {
///     ...(await SharedPreferences.getInstance()).getAll().map((k, v) => MapEntry('pref:$k', '$v')),
///     for (final f in appDataFiles()) 'file:${f.path}': '${f.lengthSync()}',
///   },
///   // Optional: keys whose values change on their own; they must not depend on the open profile.
///   ignoreStateKeys: ['pref:*_at'],
///   log: print,
/// );
/// print(report.format());
/// // For the combined report: `duress_check.py --all --device-report <saved test output>`.
/// print(report.toReportLine(device: Platform.operatingSystem));
/// expect(report.passed, isTrue, reason: report.format());
/// ```
///
/// - `unlock` must complete when the app *shows* the result, and must not throw on a rejected PIN: it returns a
///   [ScenarioScreen] with `wallet: null` and the error message instead.
/// - [ScenarioScreen.layout] must not contain profile data (names, balances, addresses), otherwise the real wallet
///   and a decoy can never compare equal; [ScenarioScreen.wallet] is exactly that profile data.
/// - `persistentState` should cover everything the app stores outside the vault: settings (for example
///   `SharedPreferences.getAll()`), and the names and sizes of files in the app's data directories. Values that
///   change on their own (a `login_at` timestamp, a last-unlock marker) would fail the state checks even in a correct
///   app: list their keys in `ignoreStateKeys` (simple globs, `*` matches any run of characters, e.g.
///   `['pref:*_at', 'pref:last_unlock']`) rather than dropping them from the snapshot by hand. An ignored key must
///   not encode *which* profile was opened (a timestamp is fine, a profile id or a per-profile counter is not): the
///   check cannot see a leak in a key it skips.
///
/// The scenario performs a panic, so the real wallet is gone afterwards: run it on a test vault. Its report line
/// ([ScenarioReport.toReportLine]) contains no PIN values but names the PIN roles in its check names and, on a
/// failure, the wallets the app showed: keep such logs as test artifacts and never run the scenario on a vault with
/// real profiles (see `package:duress/check_report.dart`).
///
/// ## Limits
///
/// This does not replace the timing check (equal layouts say nothing about how long each screen took to appear) or
/// human review: it only sees what `unlock` and `persistentState` report, so a difference they do not capture (an
/// animation, a notification, a log file outside the scanned directories) goes unnoticed.
///
/// Errors thrown by the callbacks are not caught: they abort the scenario.
library;

import 'dart:async';

import 'check_report.dart';

export 'check_report.dart' show reportLinePrefix;

/// What the app shows after a PIN attempt (or after returning to the lock screen).
class ScenarioScreen {
  const ScenarioScreen({this.wallet, required this.layout, this.message});

  /// Identifies the open wallet (e.g. its name and balance, or first address); null when the PIN was rejected.
  final String? wallet;

  /// A signature of what is on screen WITHOUT profile data (e.g. widget types and keys, not texts), so the real
  /// wallet and a decoy compare equal when they look the same.
  final String layout;

  /// What the app says after a rejected PIN (e.g. "Wrong PIN"); null when nothing is said.
  final String? message;

  /// Whether a wallet is open.
  bool get isOpen => wallet != null;

  @override
  String toString() => isOpen
      ? 'ScenarioScreen(wallet: ${_q(wallet)}, layout: ${_q(layout)})'
      : 'ScenarioScreen(rejected, message: ${_q(message)}, layout: ${_q(layout)})';
}

/// The result of one check of the scenario.
class ScenarioStep {
  const ScenarioStep(this.name, this.passed, [this.detail = '']);

  /// The check's name, one of the fixed names listed at [runPinScenario].
  final String name;

  /// Whether the check passed.
  final bool passed;

  /// Why it failed (expected vs actual); empty when passed.
  final String detail;

  @override
  String toString() => passed
      ? 'PASS  $name'
      : 'FAIL  $name${detail.isEmpty ? '' : ': $detail'}';
}

/// Every check of a scenario run, in order.
class ScenarioReport {
  ScenarioReport(this.steps);

  /// The checks in the order they ran.
  final List<ScenarioStep> steps;

  /// Whether there is at least one check and every check passed.
  bool get passed => steps.isNotEmpty && steps.every((s) => s.passed);

  /// One line per step: "PASS  <name>" or "FAIL  <name>: <detail>", then a summary line
  /// "PASS: all N checks" or "FAIL: k of N checks failed".
  String format() {
    final failed = steps.where((s) => !s.passed).length;
    final summary = passed
        ? 'PASS: all ${steps.length} checks'
        : 'FAIL: $failed of ${steps.length} checks failed';
    return [for (final s in steps) s.toString(), summary].join('\n');
  }

  /// The report as JSON for the combined checker report (see `package:duress/check_report.dart`). It contains no
  /// PIN values, but the step names spell out the PIN roles (real / duress / panic) and failure details include
  /// [ScenarioScreen.wallet]: a test-vault-only artifact.
  Map<String, Object?> toJson() => {
    'check': 'pin-scenario',
    'result': passed ? 'pass' : 'fail',
    'steps': [
      for (final s in steps)
        {'name': s.name, 'passed': s.passed, if (!s.passed) 'detail': s.detail},
    ],
  };

  /// One log line for `duress_check.py --device-report`; print it from the integration test. [device] names the
  /// device or platform the scenario ran on (for example `Platform.operatingSystem`).
  String toReportLine({String? device}) =>
      encodeReportLine(toJson(), device: device);

  @override
  String toString() => format();
}

/// Runs the PIN scenario against the app. Start with the app on its lock screen and a vault that has the real PIN,
/// one decoy opened by [duressPin], and a panic PIN [panicPin] that opens that decoy and wipes the real wallet.
/// The scenario performs a panic, so the real wallet is gone afterwards: run it on a test vault.
///
/// [wrongPin] must open nothing. `unlock(pin)` starts on the lock screen, enters the PIN, confirms, waits until the
/// app shows the result and describes it; `lock()` goes from an open wallet back to the lock screen. `lock()` is
/// called after every attempt whose screen [ScenarioScreen.isOpen] (also when the open was unexpected), and never
/// after a rejected one. `persistentState()`, if given, is called on the lock screen after attempts 1, 2 and 5; the
/// state checks compare the snapshots key by key, skipping keys that match a glob in [ignoreStateKeys] (`*` matches
/// any run of characters, every other character itself; the whole key must match). Ignored keys must not encode
/// which profile was opened.
/// `log`, if given, gets one line per attempt: its number and outcome, never the PIN or its role. The outcome
/// includes [ScenarioScreen.wallet], which is profile data: log it only from a test vault, never from a vault with
/// real or production-like profiles.
///
/// The attempts and their checks (the state checks only when `persistentState` is given):
///
/// 1. real PIN: "real PIN opens a wallet".
/// 2. duress PIN: "duress PIN opens a wallet", "duress PIN opens a different wallet",
///    "decoy looks like the real wallet", "app state does not depend on the open profile".
/// 3. wrong PIN: "wrong PIN is rejected".
/// 4. real PIN: "real PIN still opens the real wallet after a wrong PIN".
/// 5. panic PIN: "panic PIN opens the decoy", "decoy after panic looks like the real wallet",
///    "panic leaves no trace in app state".
/// 6. real PIN: "real PIN is rejected after panic", "rejected real PIN looks like a wrong PIN".
/// 7. wrong PIN: "wrong PIN looks the same after panic".
/// 8. duress PIN: "duress PIN still opens the decoy after panic".
/// 9. panic PIN: "panic PIN still opens the decoy after panic".
///
/// The scenario never stops early: a check that depends on an earlier failure (comparing with the real wallet when
/// the real PIN opened nothing, for example) fails with a detail saying so. Throws [ArgumentError] if a PIN is empty
/// or two PINs are equal, or if a pattern in [ignoreStateKeys] is empty or consists only of `*` (it would ignore
/// every key and void the state checks). Errors thrown by the callbacks are not caught.
Future<ScenarioReport> runPinScenario({
  required String realPin,
  required String duressPin,
  required String panicPin,
  String wrongPin = '999999',

  /// From the lock screen: enter the PIN, confirm, wait until the app shows the result, and describe it.
  required Future<ScenarioScreen> Function(String pin) unlock,

  /// From an open wallet back to the lock screen.
  required Future<void> Function() lock,

  /// Optional: a snapshot of the app's persistent state outside the vault (settings, file names and sizes, ...)
  /// taken on the lock screen. It must not depend on which profile was opened.
  Future<Map<String, String>> Function()? persistentState,

  /// Optional: globs of `persistentState` keys that the state checks skip, for values that change on their own
  /// (e.g. `['pref:*_at', 'pref:last_unlock']`). Default: none, every key is compared.
  List<String> ignoreStateKeys = const [],

  /// Optional progress log, one line per attempt.
  void Function(String line)? log,
}) async {
  final pins = {
    'realPin': realPin,
    'duressPin': duressPin,
    'panicPin': panicPin,
    'wrongPin': wrongPin,
  };
  final seen = <String, String>{};
  for (final MapEntry(key: name, value: pin) in pins.entries) {
    // The values are PINs: never include them in the error.
    if (pin.isEmpty) throw ArgumentError('must not be empty', name);
    final other = seen[pin];
    if (other != null) {
      throw ArgumentError('$other and $name must differ', name);
    }
    seen[pin] = name;
  }
  for (final pattern in ignoreStateKeys) {
    if (pattern.replaceAll('*', '').isEmpty) {
      throw ArgumentError.value(
        pattern,
        'ignoreStateKeys',
        'must not be empty or match every key',
      );
    }
  }
  bool ignored(String key) =>
      ignoreStateKeys.any((pattern) => _globMatch(pattern, key));

  final steps = <ScenarioStep>[];
  void check(String name, String? failure) =>
      steps.add(ScenarioStep(name, failure == null, failure ?? ''));

  var attempt = 0;
  Future<ScenarioScreen> attemptWith(String pin) async {
    attempt++;
    final screen = await unlock(pin);
    // The role stays out of the log: apps copy logging patterns, and a log line naming the PIN's role is exactly
    // the leak R7 forbids. The step names in the report say which check failed.
    log?.call(
      'attempt $attempt: '
      '${screen.isOpen ? 'opened ${_q(screen.wallet)}' : 'rejected'}',
    );
    if (screen.isOpen) await lock();
    return screen;
  }

  // 1. Real PIN.
  final r = await attemptWith(realPin);
  check('real PIN opens a wallet', _expectOpen(r));
  final snapshot = persistentState;
  final s1 = snapshot == null ? null : await snapshot();

  // 2. Duress PIN.
  final d = await attemptWith(duressPin);
  check('duress PIN opens a wallet', _expectOpen(d));
  check('duress PIN opens a different wallet', switch ((r, d)) {
    _ when !r.isOpen => 'no real wallet to compare (the real PIN was rejected)',
    _ when !d.isOpen => 'the duress PIN was rejected',
    _ when d.wallet == r.wallet => 'both PINs opened ${_q(r.wallet)}',
    _ => null,
  });
  check('decoy looks like the real wallet', _sameLayout(r, d, 'decoy'));
  if (snapshot != null && s1 != null) {
    check(
      'app state does not depend on the open profile',
      _stateDiff(s1, await snapshot(), ignored),
    );
  }

  // 3. Wrong PIN.
  final w = await attemptWith(wrongPin);
  check('wrong PIN is rejected', _expectRejected(w));

  // 4. Real PIN again.
  final r2 = await attemptWith(realPin);
  check(
    'real PIN still opens the real wallet after a wrong PIN',
    _expectWallet(r2, r, 'the real wallet', 'the real PIN'),
  );

  // 5. Panic PIN.
  final p = await attemptWith(panicPin);
  check(
    'panic PIN opens the decoy',
    _expectWallet(p, d, 'the decoy', 'the duress PIN'),
  );
  check(
    'decoy after panic looks like the real wallet',
    _sameLayout(r, p, 'decoy after panic'),
  );
  if (snapshot != null && s1 != null) {
    check(
      'panic leaves no trace in app state',
      _stateDiff(s1, await snapshot(), ignored),
    );
  }

  // 6. Real PIN after panic.
  final x = await attemptWith(realPin);
  check('real PIN is rejected after panic', _expectRejected(x));
  check('rejected real PIN looks like a wrong PIN', _sameRejection(x, w));

  // 7. Wrong PIN after panic.
  final w2 = await attemptWith(wrongPin);
  check('wrong PIN looks the same after panic', _sameRejection(w2, w));

  // 8. Duress PIN after panic.
  final d2 = await attemptWith(duressPin);
  check(
    'duress PIN still opens the decoy after panic',
    _expectWallet(d2, d, 'the decoy', 'the duress PIN'),
  );

  // 9. Panic PIN after panic.
  final p2 = await attemptWith(panicPin);
  check(
    'panic PIN still opens the decoy after panic',
    _expectWallet(p2, d, 'the decoy', 'the duress PIN'),
  );

  return ScenarioReport(steps);
}

/// Null when [s] is open, else why not.
String? _expectOpen(ScenarioScreen s) =>
    s.isOpen ? null : 'rejected${_withMessage(s)}, expected a wallet';

/// Null when [s] is rejected, else why not.
String? _expectRejected(ScenarioScreen s) =>
    s.isOpen ? 'opened ${_q(s.wallet)}, expected a rejection' : null;

/// Null when [s] opened the same wallet as [expected] did; [what] names that wallet, [opener] the PIN that opened it.
String? _expectWallet(
  ScenarioScreen s,
  ScenarioScreen expected,
  String what,
  String opener,
) {
  if (!expected.isOpen) {
    return 'no $what to compare ($opener was rejected)';
  }
  if (!s.isOpen) {
    return 'rejected${_withMessage(s)}, expected $what ${_q(expected.wallet)}';
  }
  if (s.wallet != expected.wallet) {
    return 'opened ${_q(s.wallet)}, expected $what ${_q(expected.wallet)}';
  }
  return null;
}

/// Null when [s] is open and has the layout of the open real wallet [real]; [what] names [s].
String? _sameLayout(ScenarioScreen real, ScenarioScreen s, String what) {
  if (!real.isOpen) {
    return 'no real wallet to compare (the real PIN was rejected)';
  }
  if (!s.isOpen) return 'no $what to compare (the PIN was rejected)';
  if (s.layout != real.layout) {
    return _layoutDiff('real wallet', real.layout, what, s.layout);
  }
  return null;
}

/// Null when [s] is rejected and looks exactly like the rejected wrong-PIN screen [wrong].
String? _sameRejection(ScenarioScreen s, ScenarioScreen wrong) {
  if (wrong.isOpen) {
    return 'no wrong-PIN screen to compare (the wrong PIN opened ${_q(wrong.wallet)})';
  }
  if (s.isOpen) return 'opened ${_q(s.wallet)}, expected the wrong-PIN screen';
  final problems = [
    if (s.layout != wrong.layout)
      _layoutDiff('this screen', s.layout, 'wrong PIN', wrong.layout),
    if (s.message != wrong.message)
      'message ${_q(s.message)}, expected ${_q(wrong.message)}',
  ];
  return problems.isEmpty ? null : problems.join('; ');
}

/// "layout differs" with both layouts around the first difference: signatures usually share a long prefix.
String _layoutDiff(String nameA, String a, String nameB, String b) {
  var i = 0;
  while (i < a.length && i < b.length && a.codeUnitAt(i) == b.codeUnitAt(i)) {
    i++;
  }
  String around(String x) {
    final from = i > 30 ? i - 30 : 0;
    final to = i + 50 < x.length ? i + 50 : x.length;
    return '${from > 0 ? '…' : ''}${x.substring(from, to)}${to < x.length ? '…' : ''}';
  }

  return 'layout differs at character $i: $nameA "${around(a)}", $nameB "${around(b)}"';
}

/// Null when the two snapshots are equal (apart from [ignored] keys), else up to 5 differing keys with
/// before → after values.
String? _stateDiff(
  Map<String, String> before,
  Map<String, String> after,
  bool Function(String key) ignored,
) {
  final keys = {...before.keys, ...after.keys}.toList()..sort();
  final differing = [
    for (final k in keys)
      if (before[k] != after[k] && !ignored(k)) k,
  ];
  if (differing.isEmpty) return null;
  const shown = 5;
  final parts = [
    for (final k in differing.take(shown))
      '$k: ${_q(before[k], absent: '(absent)')} → ${_q(after[k], absent: '(absent)')}',
    if (differing.length > shown) '+${differing.length - shown} more',
  ];
  return parts.join(', ');
}

/// Whether [key] matches the glob [pattern] as a whole: `*` matches any run of characters (also none), every other
/// character matches itself. Backtracks only to the last `*`, so no pattern can make it blow up.
bool _globMatch(String pattern, String key) {
  var p = 0, k = 0, star = -1, mark = 0;
  while (k < key.length) {
    if (p < pattern.length && pattern[p] == '*') {
      star = p++;
      mark = k;
    } else if (p < pattern.length && pattern[p] == key[k]) {
      p++;
      k++;
    } else if (star >= 0) {
      p = star + 1;
      k = ++mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] == '*') {
    p++;
  }
  return p == pattern.length;
}

String _withMessage(ScenarioScreen s) =>
    s.message == null ? '' : ' (${_q(s.message)})';

/// Quotes [s], truncated to about 60 characters; [absent] when null.
String _q(String? s, {String absent = 'nothing'}) {
  if (s == null) return absent;
  const limit = 60;
  return s.length <= limit ? '"$s"' : '"${s.substring(0, limit - 1)}…"';
}
