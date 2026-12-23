import 'dart:convert';
import 'dart:math';

import 'package:duress/timing_check.dart';
import 'package:test/test.dart';

const pins = {
  'real': '482915',
  'duress': '135791',
  'panic': '246802',
  'wrong': '999999',
};

const wallets = {
  'real': 'Savings',
  'duress': 'Everyday',
  'panic': 'Everyday',
  'wrong': null,
};

/// A fake monotonic clock in microseconds, advanced explicitly by the fake app.
class FakeClock {
  int micros = 0;
  int call() => micros;
  void advanceMs(double ms) => micros += (ms * 1000).round();
}

/// A fake app whose unlock costs `base` ms plus deterministic jitter, plus `extra[label]` ms for some outcomes.
/// Records the call sequence.
class FakeApp {
  FakeApp({
    this.extra = const {},
    int jitterSeed = 42,
    this.resetMs = 0,
    this.prepareMs = 0,
    this.resetRestores = true,
  }) : _jitter = Random(jitterSeed);

  final clock = FakeClock();
  final Map<String, double> extra;
  final double resetMs, prepareMs;

  /// Bug when false: `reset` leaves the vault as the last panic left it.
  final bool resetRestores;
  bool realExists = true;
  String? open;
  final Random _jitter;
  final calls = <String>[];
  final unlockedLabels = <String>[];

  static const base = 120.0;
  late final labelOf = {for (final e in pins.entries) e.value: e.key};

  Future<void> reset() async {
    calls.add('reset');
    if (resetRestores) realExists = true;
    open = null;
    clock.advanceMs(resetMs);
  }

  Future<void> prepare(String pin) async {
    calls.add('prepare:$pin');
    clock.advanceMs(prepareMs);
  }

  Future<void> unlock(String pin) async {
    calls.add('unlock:$pin');
    final label = labelOf[pin]!;
    unlockedLabels.add(label);
    if (label == 'panic') realExists = false;
    final rejected = label == 'real' && !realExists;
    open = rejected ? null : wallets[label];
    // Uniform jitter in [-5, +5) ms.
    clock.advanceMs(
      base +
          (rejected ? 0 : extra[label] ?? 0) +
          (_jitter.nextDouble() * 10 - 5),
    );
  }

  Future<String?> shown() async => open;

  Future<TimingReport> measure({
    int samples = 30,
    int seed = 0x2545f491,
    bool withPrepare = false,
  }) => measureUnlockTiming(
    pins: pins,
    reset: reset,
    unlock: unlock,
    shown: shown,
    expected: wallets,
    prepare: withPrepare ? prepare : null,
    samples: samples,
    seed: seed,
    clockMicros: clock.call,
  );
}

void main() {
  group('croppedWelchT', () {
    // The shape of a CI failure of timing.rs: "slow" is 0.6 ms slower, and a few unlocks of each stall for 30-60 ms.
    List<double> sample(double base, int seed) {
      final rng = Random(seed);
      return [
        for (var i = 0; i < 60; i++)
          base +
              rng.nextDouble() * 0.2 +
              (i % 12 == 5 ? 30 + rng.nextInt(16) * 2.0 : 0),
      ];
    }

    test('keeps a constant leak visible through stalls', () {
      final slow = sample(2.33, 1), fast = sample(1.74, 2);
      expect(
        welchT(slow, fast).abs(),
        lessThan(defaultTimingThreshold),
        reason: 'without cropping the stalls hide the leak',
      );
      expect(
        croppedWelchT(slow, fast).abs(),
        greaterThan(defaultTimingThreshold),
      );
    });

    test('TimingReport uses it: the leak fails the report', () {
      final report = TimingReport({
        'slow': sample(2.33, 1),
        'fast': sample(1.74, 2),
      });
      expect(report.passed, isFalse);
      expect(report.worst.t, croppedWelchT(sample(2.33, 1), sample(1.74, 2)));
    });

    test('equal distributions with stalls stay below the threshold', () {
      expect(
        croppedWelchT(sample(2.33, 3), sample(2.33, 4)).abs(),
        lessThan(defaultTimingThreshold),
      );
    });

    test('drops the values above the pooled 90th percentile', () {
      // 20 values pooled: the limit is sorted[18] = 9, so only 100 is dropped.
      final a = <double>[1, 2, 3, 4, 5, 6, 7, 8, 9, 100];
      final b = <double>[1, 2, 3, 4, 5, 6, 7, 8, 9, 9];
      expect(croppedWelchT(a, b), welchT([1, 2, 3, 4, 5, 6, 7, 8, 9], b));
    });

    test('small samples keep everything', () {
      expect(
        croppedWelchT([1, 2, 3, 4], [2, 4, 6]),
        welchT([1, 2, 3, 4], [2, 4, 6]),
      );
    });

    test('falls back to the whole samples when one would be cropped away', () {
      final a = List<double>.filled(18, 1);
      final b = <double>[5, 6];
      expect(croppedWelchT(a, b), welchT(a, b));
      expect(croppedWelchT(a, b), lessThan(-defaultTimingThreshold));
    });

    test('is antisymmetric', () {
      final a = sample(2.0, 5), b = sample(2.1, 6);
      expect(croppedWelchT(a, b), closeTo(-croppedWelchT(b, a), 1e-12));
    });

    test('throws for fewer than 2 values', () {
      expect(() => croppedWelchT([1], [1, 2]), throwsArgumentError);
      expect(() => croppedWelchT([1, 2], []), throwsArgumentError);
    });
  });

  group('welchT', () {
    test('matches a hand-computed example', () {
      // a = [1, 2, 3, 4]: mean 2.5, variance (2.25 + 0.25 + 0.25 + 2.25) / 3 = 5/3
      // b = [2, 4, 6]:    mean 4,   variance (4 + 0 + 4) / 2 = 4
      // se = sqrt((5/3) / 4 + 4 / 3) = sqrt(0.41667 + 1.33333) = sqrt(1.75) = 1.3228757
      // t = (2.5 - 4) / 1.3228757 = -1.1338934
      expect(welchT([1, 2, 3, 4], [2, 4, 6]), closeTo(-1.1338934, 1e-6));
    });

    test('is antisymmetric', () {
      final a = [10.0, 12.5, 11.0, 13.2, 9.8];
      final b = [11.0, 14.0, 15.5, 12.0];
      expect(welchT(a, b), closeTo(-welchT(b, a), 1e-12));
      expect(welchT(a, b), isNot(0));
    });

    test('is 0 for identical constant samples', () {
      expect(welchT([5, 5, 5], [5, 5, 5, 5]), 0);
    });

    test('is ±infinity for constant samples with different means', () {
      expect(welchT([100, 100], [200, 200]), double.negativeInfinity);
      expect(welchT([200, 200], [100, 100]), double.infinity);
    });

    test('throws for fewer than 2 values', () {
      expect(() => welchT([1], [1, 2]), throwsArgumentError);
      expect(() => welchT([1, 2], []), throwsArgumentError);
    });

    test('throws for values that are not finite', () {
      // NaN would make every comparison false: a report with it could pass, or fail to encode.
      expect(() => welchT([1, double.nan], [1, 2]), throwsArgumentError);
      expect(
        () => croppedWelchT([1, 2], [1, double.infinity]),
        throwsArgumentError,
      );
      expect(
        () => TimingReport({
          'a': [1, 2, 3],
          'b': [1, 2, 3],
          'c': [1, double.nan, 3],
        }).passed,
        throwsArgumentError,
      );
    });
  });

  group('median', () {
    test('odd length', () => expect(median([3, 1, 2]), 2));
    test(
      'even length gives the upper median',
      () => expect(median([4, 1, 3, 2]), 3),
    );
    test('unsorted input is not modified', () {
      final xs = [9.0, 1.0, 5.0, 7.0, 3.0];
      expect(median(xs), 5);
      expect(xs, [9.0, 1.0, 5.0, 7.0, 3.0]);
    });
    test(
      'throws on empty input',
      () => expect(() => median([]), throwsArgumentError),
    );
  });

  group('TimingReport', () {
    final report = TimingReport({
      'real': [100, 101, 102, 99],
      'duress': [100, 102, 101, 100],
      'panic': [101, 100, 99, 102],
      'wrong': [150, 151, 149, 152],
    });

    test('pairs: every i < j in label order', () {
      expect(report.pairs.map((p) => '${p.a}/${p.b}'), [
        'real/duress',
        'real/panic',
        'real/wrong',
        'duress/panic',
        'duress/wrong',
        'panic/wrong',
      ]);
      for (final p in report.pairs) {
        expect(p.t, croppedWelchT(report.millis[p.a]!, report.millis[p.b]!));
      }
    });

    test('worst and passed', () {
      expect({report.worst.a, report.worst.b}, contains('wrong'));
      expect(report.passed, isFalse);
    });

    test('format() lines', () {
      final lines = report.format().split('\n');
      expect(lines, hasLength(4 + 6 + 1));
      expect(lines[0], '  real: median 101.0 ms, n = 4');
      expect(lines[3], ' wrong: median 151.0 ms, n = 4');
      expect(
        lines[4],
        matches(RegExp(r'^t\(real vs duress\) = [+-]\d+\.\d\d$')),
      );
      expect(lines[6], startsWith('t(real vs wrong) = -'));
      expect(lines.last, startsWith('FAIL: largest |t| = '));
      expect(
        lines.last,
        endsWith('>= 4.5 — the unlock time reveals the outcome'),
      );
    });

    test('format() on a pass', () {
      final ok = TimingReport({
        'a': [1, 2, 3],
        'b': [1, 2, 3],
      });
      expect(ok.passed, isTrue);
      expect(
        ok.format().split('\n').last,
        'PASS: largest |t| = 0.00 (a vs b) < 4.5',
      );
      expect(ok.format(), contains('t(a vs b) = +0.00'));
    });

    test('toReportLine: medians, pairs and the worst pair, no raw samples', () {
      final line = report.toReportLine(device: 'ios');
      expect(line, startsWith(reportLinePrefix));
      final json =
          jsonDecode(line.substring(reportLinePrefix.length))
              as Map<String, Object?>;
      expect(json['format'], 1);
      expect(json['check'], 'unlock-timing');
      expect(json['result'], 'fail');
      expect(json['threshold'], 4.5);
      expect(json['device'], 'ios');
      expect(json['outcomes'], {
        'real': {'n': 4, 'median_ms': 101.0},
        'duress': {'n': 4, 'median_ms': 101.0},
        'panic': {'n': 4, 'median_ms': 101.0},
        'wrong': {'n': 4, 'median_ms': 151.0},
      });
      expect((json['pairs'] as List), hasLength(6));
      final worst = json['worst'] as Map;
      expect({worst['a'], worst['b']}, contains('wrong'));
      expect((worst['t'] as num).abs(), closeTo(report.worst.t.abs(), 0.001));
    });

    test('a t just below the threshold is written at full precision', () {
      // Rounded to three decimals this t would read 4.500 and fail in the checker although it passed here.
      List<double> samples(int offsetMicros) => [
        for (var i = 0; i < 30; i++)
          (750000 + offsetMicros + (i.isEven ? -908 : 908)) / 1000,
      ];
      final r = TimingReport({
        'real': samples(1073),
        'duress': samples(0),
        'panic': samples(0),
        'wrong': samples(0),
      });
      expect(r.passed, isTrue);
      expect(r.worst.t.abs(), inExclusiveRange(4.4995, 4.5));
      final json =
          jsonDecode(r.toReportLine().substring(reportLinePrefix.length))
              as Map<String, Object?>;
      expect(json['result'], 'pass');
      expect((json['worst'] as Map)['t'], r.worst.t);
      expect(
        [for (final p in json['pairs'] as List) (p as Map)['t']],
        [for (final p in r.pairs) p.t],
      );
    });

    test(
      'constant, different samples fail and encode t as a finite number',
      () {
        final r = TimingReport({
          'real': [100, 100, 100],
          'wrong': [200, 200, 200],
        });
        expect(r.passed, isFalse);
        final json =
            jsonDecode(r.toReportLine().substring(reportLinePrefix.length))
                as Map<String, Object?>;
        expect(json['result'], 'fail');
        expect((json['worst'] as Map)['t'], -1e9);
      },
    );

    test('custom threshold', () {
      final r = TimingReport(report.millis, threshold: 1e9);
      expect(r.passed, isTrue);
    });
  });

  group('measureUnlockTiming', () {
    test('equal cost: passes, exactly `samples` values per label', () async {
      final app = FakeApp();
      final report = await app.measure(samples: 30);
      expect(report.millis.keys, pins.keys);
      for (final xs in report.millis.values) {
        expect(xs, hasLength(30));
        for (final x in xs) {
          expect(x, inInclusiveRange(115, 125));
        }
      }
      expect(report.passed, isTrue, reason: report.format());
      expect(report.format(), contains('PASS'));
    });

    test('a leak in one outcome fails', () async {
      final app = FakeApp(extra: {'wrong': 8});
      final report = await app.measure(samples: 30);
      expect(report.passed, isFalse, reason: report.format());
      expect({report.worst.a, report.worst.b}, contains('wrong'));
      expect(report.format(), contains('FAIL'));
      // The pairs without 'wrong' stay small.
      for (final p in report.pairs.where(
        (p) => p.a != 'wrong' && p.b != 'wrong',
      )) {
        expect(p.t.abs(), lessThan(4.5));
      }
    });

    test('reset before every unlock, not timed', () async {
      final app = FakeApp(resetMs: 10000);
      final report = await app.measure(samples: 5);
      expect(app.calls, hasLength(2 * 4 * 5));
      for (var i = 0; i < app.calls.length; i += 2) {
        expect(app.calls[i], 'reset');
        expect(app.calls[i + 1], startsWith('unlock:'));
      }
      for (final xs in report.millis.values) {
        for (final x in xs) {
          expect(x, inInclusiveRange(115, 125));
        }
      }
    });

    test(
      'prepare with the right PIN between reset and unlock, not timed',
      () async {
        final app = FakeApp(resetMs: 3000, prepareMs: 7000);
        final report = await app.measure(samples: 5, withPrepare: true);
        expect(app.calls, hasLength(3 * 4 * 5));
        for (var i = 0; i < app.calls.length; i += 3) {
          expect(app.calls[i], 'reset');
          expect(app.calls[i + 1], startsWith('prepare:'));
          final pin = app.calls[i + 1].substring('prepare:'.length);
          expect(app.calls[i + 2], 'unlock:$pin');
        }
        for (final xs in report.millis.values) {
          for (final x in xs) {
            expect(x, inInclusiveRange(115, 125));
          }
        }
      },
    );

    test('order is interleaved and deterministic for a seed', () async {
      final a = FakeApp();
      await a.measure(samples: 10, seed: 7);
      final b = FakeApp();
      await b.measure(samples: 10, seed: 7);
      final c = FakeApp();
      await c.measure(samples: 10, seed: 8);

      expect(a.unlockedLabels, b.unlockedLabels);
      expect(a.unlockedLabels, isNot(c.unlockedLabels));
      // Not grouped by outcome: the first `samples` unlocks are not all the same label.
      expect(a.unlockedLabels.take(10).toSet().length, greaterThan(1));
      expect(a.unlockedLabels.where((l) => l == 'panic'), hasLength(10));
    });

    test('durations are recorded in measurement order per label', () async {
      final seen = <String, List<double>>{};
      final app = FakeApp();
      final report = await measureUnlockTiming(
        pins: pins,
        reset: app.reset,
        unlock: app.unlock,
        shown: app.shown,
        expected: wallets,
        samples: 4,
        clockMicros: app.clock.call,
        onSample: (label, index, total, ms) => (seen[label] ??= []).add(ms),
      );
      expect(report.millis, seen);
    });

    test('onSample is called once per sample with increasing index', () async {
      final indices = <int>[];
      final totals = <int>{};
      final labels = <String>[];
      final app = FakeApp();
      await measureUnlockTiming(
        pins: pins,
        reset: app.reset,
        unlock: app.unlock,
        shown: app.shown,
        expected: wallets,
        samples: 6,
        clockMicros: app.clock.call,
        onSample: (label, index, total, ms) {
          indices.add(index);
          totals.add(total);
          labels.add(label);
          expect(ms, inInclusiveRange(115, 125));
        },
      );
      expect(indices, List.generate(24, (i) => i));
      expect(totals, {24});
      expect(labels, app.unlockedLabels);
    });

    test('default clock measures real time', () async {
      final report = await measureUnlockTiming(
        pins: {'a': '1', 'b': '2'},
        reset: () async {},
        unlock: (pin) => Future.delayed(const Duration(milliseconds: 2)),
        shown: () async => null,
        expected: {'a': null, 'b': null},
        samples: 2,
      );
      for (final xs in report.millis.values) {
        for (final x in xs) {
          expect(x, greaterThanOrEqualTo(1.5));
        }
      }
    });

    test('a reset that does not restore the vault is an error', () async {
      // The real wallet takes 400 ms longer; after the first panic every "real" sample would time a rejected PIN.
      final app = FakeApp(extra: {'real': 400}, resetRestores: false);
      await expectLater(
        app.measure(),
        throwsA(
          isA<StateError>().having(
            (e) => e.message,
            'message',
            allOf(
              contains('(real) showed a rejection, expected "Savings"'),
              isNot(contains(pins['real']!)),
            ),
          ),
        ),
      );
    });

    test('says when typing is part of the measured time', () async {
      final without = await FakeApp().measure(samples: 2);
      expect(without.notes, [startsWith('no prepare: ')]);
      expect(without.format(), contains('NOTE  no prepare: '));
      expect(without.toJson()['notes'], without.notes);
      final report = await FakeApp().measure(samples: 2, withPrepare: true);
      expect(report.notes, isEmpty);
      expect(report.toJson(), isNot(contains('notes')));
    });

    group('argument errors', () {
      Future<TimingReport> run(
        Map<String, String> pins, {
        int samples = 2,
        Map<String, String?>? expected,
      }) => measureUnlockTiming(
        pins: pins,
        reset: () async {},
        unlock: (_) async {},
        shown: () async => null,
        expected: expected ?? {for (final label in pins.keys) label: null},
        samples: samples,
        clockMicros: () => 0,
      );

      test('expected needs the labels of pins', () {
        expect(run(pins, expected: {'real': 'Savings'}), throwsArgumentError);
        expect(
          run({'a': '1', 'b': '2'}, expected: {'a': null, 'c': null}),
          throwsArgumentError,
        );
      });

      test(
        'one outcome',
        () => expect(run({'real': '1'}), throwsArgumentError),
      );
      test(
        'samples < 2',
        () => expect(run(pins, samples: 1), throwsArgumentError),
      );
      test(
        'duplicate PIN',
        () => expect(
          run({'real': '1', 'duress': '2', 'panic': '1'}),
          throwsArgumentError,
        ),
      );
    });
  });
}
