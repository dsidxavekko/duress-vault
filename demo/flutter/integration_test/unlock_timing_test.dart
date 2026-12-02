// App-level timing check (docs/INTEGRATION.md §3, "The same unlock time"): the time from tapping "Unlock" to the
// app showing the result must not reveal whether the PIN was the real one, a duress PIN, a panic PIN or a wrong one.
//
// Same method as the library's statistical test (crates/duress-core/tests/timing.rs: Welch's t-test between every
// pair of outcomes, dudect threshold 4.5), but through the demo's own unlock path — the UI, the background isolate,
// the real KDF parameters and the platform device secret — so it also catches leaks the app adds on top of the
// library (profile-dependent loading, animations or network requests before the wallet screen is shown).
//
// Before every attempt the vault file is restored from a copy taken right after setup, so every attempt (panic
// included) starts from the same vault. Every attempt costs at least 750 ms, so the default 30 samples per outcome
// take about two minutes:
//   flutter test integration_test/unlock_timing_test.dart -d <device> [--dart-define=TIMING_SAMPLES=60]
// The result is detected by polling frames, so durations are quantised to about one frame (~16 ms) for every
// outcome alike.
import 'dart:io';

import 'package:duress/timing_check.dart';
import 'package:duress_demo/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:material_ui/material_ui.dart';

import 'common.dart';

const samples = int.fromEnvironment('TIMING_SAMPLES', defaultValue: 30);

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('unlock time does not reveal the outcome', (t) async {
    await resetDemo();
    await t.pumpWidget(const DemoApp());
    await createDemoVault(t);

    final path = await vaultPath();
    final snapshot = File(path).readAsBytesSync();
    final pins = {
      'real': demoSetup['realPin']!,
      'duress': demoSetup['decoyPin']!,
      'panic': demoSetup['panicPin']!,
      'wrong': '999999',
    };
    // What the app must show for each outcome: the real wallet, the decoy (duress and panic), or "Wrong PIN".
    final expected = {
      'real': demoSetup['realBalance'],
      'duress': demoSetup['decoyBalance'],
      'panic': demoSetup['decoyBalance'],
      'wrong': null,
    };

    final balance = find.byKey(const Key('balance'));
    final wrong = find.byKey(const Key('wrongPin'));
    // The button says "Checking…" while an attempt is running.
    final idle = find.text('Unlock');

    final report = await measureUnlockTiming(
      pins: pins,
      samples: samples,
      reset: () async {
        if (find.byKey(const Key('lock')).evaluate().isNotEmpty) {
          await t.tap(find.byKey(const Key('lock')));
          await pumpUntil(t, find.byKey(const Key('pinField')));
        }
        File(path).writeAsBytesSync(snapshot, flush: true);
        await t.pump();
      },
      prepare: (pin) => t.enterText(find.byKey(const Key('pinField')), pin),
      unlock: (pin) async {
        await t.tap(find.byKey(const Key('unlock')));
        final end = DateTime.now().add(const Duration(seconds: 30));
        while (DateTime.now().isBefore(end)) {
          await t.pump();
          if (balance.evaluate().isNotEmpty ||
              (wrong.evaluate().isNotEmpty && idle.evaluate().isNotEmpty)) {
            return;
          }
        }
        throw TestFailure('no result within 30 s');
      },
      onSample: (label, i, total, ms) {
        final shown = balance.evaluate().isEmpty
            ? null
            : t.widget<Text>(balance).data;
        expect(shown, expected[label], reason: 'sample $i ($label)');
        if ((i + 1) % 20 == 0) debugPrint('timing: ${i + 1}/$total');
      },
    );

    debugPrint(report.format());
    // One line for the combined checker report: duress_check.py --all --device-report <this test's output>.
    debugPrint(report.toReportLine(device: Platform.operatingSystem));
    expect(
      report.passed,
      isTrue,
      reason:
          'unlock time distinguishes ${report.worst.a} from '
          '${report.worst.b}: |t| = ${report.worst.t.abs().toStringAsFixed(2)}',
    );
  });
}
