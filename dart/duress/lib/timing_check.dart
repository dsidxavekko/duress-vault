/// App-level timing check: does the time an app takes to unlock reveal which PIN was entered?
///
/// This is the app-level counterpart of the Rust core's statistical timing test
/// (`crates/duress-core/tests/timing.rs`). The library pads every unlock to the same minimum duration
/// (`min_unlock_duration`), but the app can undo that padding with its own work: a profile-dependent animation, a
/// network request before the home screen, deleting files after a panic in the foreground, and so on. See
/// docs/INTEGRATION.md §3, "The same unlock time".
///
/// ## Method (as in dudect)
///
/// [measureUnlockTiming] times many unlocks per outcome (for example real / duress / panic / wrong PIN), in a
/// shuffled order so that drift (thermal throttling, caches, disk) affects every outcome alike. Then Welch's t-test
/// is computed between every pair of outcomes. With `|t| >= 4.5` ([defaultTimingThreshold], dudect's threshold)
/// the timing distributions differ with overwhelming confidence: the unlock time reveals the outcome.
///
/// Like dudect (and timing.rs), the slowest measurements are cropped before the t-test ([croppedWelchT]): for each
/// pair, values above the 90th percentile of the two samples together are dropped. A few unlocks that the device
/// stalls (garbage collection, a busy CI machine) would otherwise swamp the variance and hide a real, constant
/// difference; a leak shifts the whole distribution and survives the crop.
///
/// ## Usage
///
/// ```dart
/// import 'package:duress/timing_check.dart';
///
/// final report = await measureUnlockTiming(
///   pins: {'real': '482915', 'duress': '135791', 'panic': '246802', 'wrong': '999999'},
///   // Restore the vault bytes saved right after setup and return to the lock screen. Not timed.
///   reset: () async { ... },
///   // Type the PIN into the field. Not timed.
///   prepare: (pin) async { ... },
///   // Tap "OK" and complete when the app SHOWS the result (home screen or error).
///   unlock: (pin) async { ... },
///   // Which wallet is open now, null on the lock screen. Not timed.
///   shown: () async => walletNameOrNull(),
///   // What each PIN must open: a sample that did something else stops the measurement.
///   expected: {'real': 'Savings', 'duress': 'Everyday', 'panic': 'Everyday', 'wrong': null},
///   samples: 30,
/// );
/// print(report.format());
/// // For the combined report: `duress_check.py --all --device-report <saved test output>`.
/// print(report.toReportLine(device: Platform.operatingSystem));
/// expect(report.passed, isTrue, reason: report.format());
/// ```
///
/// - `reset` should restore a snapshot of the vault file(s) taken after setup, so that every sample starts from the
///   same state. This is what makes the panic outcome measurable repeatedly: a panic unlock destroys the real
///   profile, and the next sample must start with it present again. `reset` is awaited before every sample and is
///   not included in the measured time.
/// - `unlock` should complete when the app *shows* the result (the wallet's home screen, or the "wrong PIN" error),
///   not when the library call returns: an observer sees the screen, so that is the moment that must not depend on
///   the outcome.
/// - `shown` and `expected` prove that every sample measured what its label says. Without them a `reset` that does not
///   bring the vault back goes unnoticed: after the first panic every "real" sample would time a rejected PIN, and the
///   check would pass.
///
/// ## Limits
///
/// A pass with `n` samples per outcome only rules out differences large enough to show at that `n`: for a fixed
/// difference in means, `t` grows with `sqrt(n)`, so a small leak may pass at 30 samples and fail at 300. A failure,
/// on the other hand, is strong evidence. Run with more samples (and on real devices) before relying on a pass.
///
/// This library is pure Dart (no FFI, no native code), so it can be used from plain `dart test`, Flutter
/// integration tests or any other harness.
library;

import 'dart:async';
import 'dart:math';

import 'check_report.dart';

export 'check_report.dart' show reportLinePrefix;

/// Welch's t statistic for two samples (sample variance with n-1). When the standard error is 0 (both samples
/// constant), returns 0 if the means are equal and ±infinity if they differ: two constant, different samples are
/// completely separated.
/// Throws ArgumentError if either list has fewer than 2 values or a value that is not finite.
double welchT(List<double> a, List<double> b) {
  if (a.length < 2)
    throw ArgumentError.value(a, 'a', 'needs at least 2 values');
  if (b.length < 2)
    throw ArgumentError.value(b, 'b', 'needs at least 2 values');
  _requireFinite(a, 'a');
  _requireFinite(b, 'b');
  final (ma, va) = _meanVar(a);
  final (mb, vb) = _meanVar(b);
  final se = sqrt(va / a.length + vb / b.length);
  if (se == 0)
    return ma == mb ? 0 : (ma > mb ? double.infinity : double.negativeInfinity);
  return (ma - mb) / se;
}

/// A NaN or infinite duration would turn t into NaN, which every comparison treats as false: the report could then
/// pass, or fail to encode. Refuse it instead.
void _requireFinite(List<double> xs, String name) {
  if (!xs.every((x) => x.isFinite))
    throw ArgumentError.value(xs, name, 'values must be finite');
}

/// Mean and sample variance (divided by n-1).
(double, double) _meanVar(List<double> xs) {
  final n = xs.length;
  final mean = xs.fold<double>(0, (s, x) => s + x) / n;
  final variance =
      xs.fold<double>(0, (s, x) => s + (x - mean) * (x - mean)) / (n - 1);
  return (mean, variance);
}

/// Share of the pooled durations of a pair kept for the t-test; the slowest rest is cropped. Same as timing.rs.
const double timingCropKeep = 0.9;

/// Welch's t after dropping, from both samples, the values above the [timingCropKeep] percentile of the two pooled
/// together (`sorted[min(floor(n * keep), n - 1)]`, as in timing.rs). Falls back to [welchT] on the whole samples
/// when fewer than 2 values of either would remain: then one sample lies almost entirely above the other.
/// Throws ArgumentError if either list has fewer than 2 values or a value that is not finite.
double croppedWelchT(List<double> a, List<double> b) {
  if (a.length < 2)
    throw ArgumentError.value(a, 'a', 'needs at least 2 values');
  if (b.length < 2)
    throw ArgumentError.value(b, 'b', 'needs at least 2 values');
  _requireFinite(a, 'a');
  _requireFinite(b, 'b');
  final pooled = [...a, ...b]..sort();
  final limit =
      pooled[min((pooled.length * timingCropKeep).floor(), pooled.length - 1)];
  final ca = [
    for (final x in a)
      if (x <= limit) x,
  ];
  final cb = [
    for (final x in b)
      if (x <= limit) x,
  ];
  if (ca.length < 2 || cb.length < 2) return welchT(a, b);
  return welchT(ca, cb);
}

/// Median (upper median for even lengths, like timing.rs: sorted[n ~/ 2]). Throws ArgumentError on empty input.
double median(List<double> xs) {
  if (xs.isEmpty) throw ArgumentError.value(xs, 'xs', 'must not be empty');
  final sorted = [...xs]..sort();
  return sorted[sorted.length ~/ 2];
}

/// dudect's threshold.
const double defaultTimingThreshold = 4.5;

/// Welch's t (after cropping, see [croppedWelchT]) between the durations of two outcomes.
class TimingPair {
  /// Outcome labels, [a] before [b] in the label order of `pins`.
  final String a, b;

  /// `croppedWelchT(millis[a], millis[b])`: positive when [a] is slower.
  final double t;

  const TimingPair(this.a, this.b, this.t);

  @override
  String toString() => 't($a vs $b) = ${_signed(t)}';
}

/// Durations per outcome and the pairwise Welch's t-test between them.
class TimingReport {
  TimingReport(
    this.millis, {
    this.threshold = defaultTimingThreshold,
    this.notes = const [],
  });

  /// Durations in milliseconds per outcome label, in the order they were measured; label order = insertion order.
  final Map<String, List<double>> millis;

  /// `|t|` at or above this means the timing reveals the outcome.
  final double threshold;

  /// What makes this measurement weaker than it could be. They do not change the result.
  final List<String> notes;

  /// Every pair `i < j` in label order.
  List<TimingPair> get pairs {
    final labels = millis.keys.toList();
    return [
      for (var i = 0; i < labels.length; i++)
        for (var j = i + 1; j < labels.length; j++)
          TimingPair(
            labels[i],
            labels[j],
            croppedWelchT(millis[labels[i]]!, millis[labels[j]]!),
          ),
    ];
  }

  /// The pair with the largest `|t|` (the first such pair on ties). Throws [StateError] with fewer than 2 labels.
  TimingPair get worst {
    final all = pairs;
    if (all.isEmpty)
      throw StateError('a timing report needs at least 2 outcomes');
    return all.reduce((w, p) => p.t.abs() > w.t.abs() ? p : w);
  }

  /// Whether every pair stays below [threshold].
  bool get passed => worst.t.abs() < threshold;

  /// Human-readable report: one line per outcome with its median and n, one line per pair, one line
  /// "NOTE  <text>" per note, then the verdict.
  String format() {
    final width = millis.keys.fold<int>(0, (w, l) => max(w, l.length));
    final all = pairs;
    final w = worst;
    final verdict = w.t.abs() < threshold
        ? 'PASS: largest |t| = ${w.t.abs().toStringAsFixed(2)} (${w.a} vs ${w.b}) < $threshold'
        : 'FAIL: largest |t| = ${w.t.abs().toStringAsFixed(2)} (${w.a} vs ${w.b}) >= $threshold'
              ' — the unlock time reveals the outcome';
    return [
      for (final MapEntry(key: label, value: xs) in millis.entries)
        '${label.padLeft(width)}: median ${median(xs).toStringAsFixed(1)} ms, n = ${xs.length}',
      for (final p in all) p.toString(),
      for (final n in notes) 'NOTE  $n',
      verdict,
    ].join('\n');
  }

  /// The report as JSON for the combined checker report (see `package:duress/check_report.dart`): the median and
  /// sample count per outcome and every pair's t, not the raw durations. It contains no PIN values, but it is keyed
  /// by the outcome labels of `pins` (real / duress / panic / wrong) and so states per-role timing: measure on test
  /// vaults only and keep the line as a test artifact.
  Map<String, Object?> toJson() {
    final w = worst;
    Map<String, Object?> pair(TimingPair p) => {
      'a': p.a,
      'b': p.b,
      't': _reportT(p.t),
    };
    return {
      'check': 'unlock-timing',
      'result': passed ? 'pass' : 'fail',
      'threshold': threshold,
      'outcomes': {
        for (final MapEntry(key: label, value: xs) in millis.entries)
          label: {'n': xs.length, 'median_ms': _round(median(xs))},
      },
      'pairs': [for (final p in pairs) pair(p)],
      'worst': pair(w),
      if (notes.isNotEmpty) 'notes': notes,
    };
  }

  /// One log line for `duress_check.py --device-report`; print it from the integration test. [device] names the
  /// device or platform the measurement ran on (for example `Platform.operatingSystem`).
  String toReportLine({String? device}) =>
      encodeReportLine(toJson(), device: device);

  @override
  String toString() => format();
}

double _round(double x) => (x * 1000).roundToDouble() / 1000;

/// JSON has no infinity: an infinite t (constant, different samples) is written as ±[_reportTLimit], which fails
/// any threshold. A finite t keeps full precision: the checker applies the threshold to it, so a rounded value could
/// turn a pass just below the threshold into a fail.
const double _reportTLimit = 1e9;
double _reportT(double t) => t.isFinite ? t : t.sign * _reportTLimit;

String _signed(double t) => '${t >= 0 ? '+' : ''}${t.toStringAsFixed(2)}';

/// Times `samples` calls of `unlock` per outcome, interleaved in a shuffled order (Fisher–Yates with
/// `Random(seed)`), so drift (thermal, caches, disk) affects every outcome alike. Before EVERY sample `reset()` is
/// awaited and NOT timed (the app restores the vault and returns to the lock screen). `unlock(pin)` is timed from
/// the call until its future completes. `onSample`, if given, is called after each sample (label, index 0-based across all
/// samples, total, ms) for progress logging.
/// Throws ArgumentError if pins has fewer than 2 entries, if samples < 2, or if two labels share a PIN.
/// `clockMicros` is for tests: a monotonic clock in microseconds; the default uses a Stopwatch.
///
/// `prepare(pin)`, if given, is awaited after `reset()` and before the timed `unlock(pin)`, and is NOT timed: the
/// app types the PIN into the field there, and `unlock` only taps the confirm button and waits for the result, so
/// the typing time (which may depend on the PIN) is not measured. Without it the noise of typing can hide a real
/// difference, and the report says so. Per sample: reset, prepare, unlock (timed), shown, onSample.
///
/// `shown()` is awaited after every sample and is NOT timed: it identifies the open wallet (its name and balance, for
/// example), or returns null when the PIN was rejected. The result must equal `expected[label]`; otherwise the sample
/// did not measure what its label says and the call ends with a [StateError] that names the label, never the PIN.
/// `expected` needs exactly the labels of `pins` ([ArgumentError] otherwise).
///
/// Errors thrown by the callbacks are not caught: they abort the measurement. A wrong PIN should therefore
/// complete normally (with the app showing its error), not throw.
Future<TimingReport> measureUnlockTiming({
  required Map<String, String> pins,
  required Future<void> Function() reset,
  required Future<void> Function(String pin) unlock,
  required Future<String?> Function() shown,
  required Map<String, String?> expected,
  Future<void> Function(String pin)? prepare,
  int samples = 30,
  int seed = 0x2545f491,
  double threshold = defaultTimingThreshold,
  void Function(String label, int index, int total, double ms)? onSample,
  int Function()? clockMicros,
}) async {
  if (pins.length < 2)
    throw ArgumentError.value(pins, 'pins', 'needs at least 2 outcomes');
  if (samples < 2)
    throw ArgumentError.value(samples, 'samples', 'must be at least 2');
  final seen = <String, String>{};
  for (final MapEntry(key: label, value: pin) in pins.entries) {
    final other = seen[pin];
    if (other != null) {
      throw ArgumentError.value(
        pins,
        'pins',
        '"$other" and "$label" share the same PIN',
      );
    }
    seen[pin] = label;
  }

  if (expected.length != pins.length || !pins.keys.every(expected.containsKey))
    throw ArgumentError.value(
      expected.keys.toList(),
      'expected',
      'needs the same labels as pins',
    );

  final clock = clockMicros ?? _stopwatchClock();

  final labels = pins.keys.toList();
  final order = [for (final label in labels) ...List.filled(samples, label)];
  final rng = Random(seed);
  for (var i = order.length - 1; i > 0; i--) {
    final j = rng.nextInt(i + 1);
    final tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }

  final millis = {for (final label in labels) label: <double>[]};
  for (var index = 0; index < order.length; index++) {
    final label = order[index];
    final pin = pins[label]!;
    await reset();
    if (prepare != null) await prepare(pin);
    final start = clock();
    await unlock(pin);
    final ms = (clock() - start) / 1000.0;
    final wallet = await shown();
    if (wallet != expected[label]) {
      String describe(String? w) => w == null ? 'a rejection' : '"$w"';
      throw StateError(
        'sample ${index + 1} ($label) showed ${describe(wallet)}, expected ${describe(expected[label])}: '
        'does reset restore the vault?',
      );
    }
    millis[label]!.add(ms);
    onSample?.call(label, index, order.length, ms);
  }
  return TimingReport(
    millis,
    threshold: threshold,
    notes: [
      if (prepare == null)
        'no prepare: typing the PIN is part of the measured time and can hide a difference',
    ],
  );
}

int Function() _stopwatchClock() {
  final sw = Stopwatch()..start();
  return () => sw.elapsedMicroseconds;
}
