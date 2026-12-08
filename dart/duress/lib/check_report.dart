/// Machine-readable report lines for the integration checker's device parts.
///
/// The PIN scenario (`package:duress/pin_scenario.dart`) and the app-level timing check
/// (`package:duress/timing_check.dart`) run on a device, inside the app's integration tests; the static scan
/// (`tools/duress-check`) runs on the developer's machine. To get one pass/fail verdict over all three, the device
/// parts print their result as a single log line:
///
/// ```text
/// duress-check-report: {"format":1,"check":"pin-scenario","result":"pass",...}
/// ```
///
/// and `duress_check.py --all --device-report <log>` reads those lines from the saved test output (for example
/// `flutter test integration_test -d <device> 2>&1 | tee device.log`) together with the static scan. See
/// tools/duress-check/README.md, "One report for all three parts".
///
/// The lines contain no PIN values, but they are not free of profile metadata: they carry the outcome *roles*
/// (real / duress / panic / wrong) in the check names and timing labels, the per-role timing statistics, and (on a
/// failure) the wallet descriptions the app's callbacks returned. A line therefore says that a duress and a panic PIN
/// exist and how each behaves. Produce them from test vaults only, never on a vault with real or production-like
/// profiles, and treat the saved logs as test artifacts.
library;

import 'dart:convert';

/// Marks a report line in the test output. `duress_check.py` looks for it anywhere in a line, so platform log
/// prefixes (`I/flutter (1234): `) do not matter.
const String reportLinePrefix = 'duress-check-report: ';

/// Version of the JSON in report lines; `duress_check.py` refuses versions it does not know.
const int reportFormat = 1;

/// Identifies the test run, from `--dart-define=DURESS_CHECK_RUN_ID=<id>`; empty when not given. Report lines
/// carry it, and `duress_check.py --run-id <id>` fails any line from another run, so an old log cannot be reused.
const String reportRunId = String.fromEnvironment('DURESS_CHECK_RUN_ID');

/// `prefix + JSON` on one line. [json] gets `format` (and `device` and `run_id` when set) added in front.
String encodeReportLine(Map<String, Object?> json, {String? device}) =>
    reportLinePrefix +
    jsonEncode({
      'format': reportFormat,
      ...json,
      if (device != null) 'device': device,
      if (reportRunId.isNotEmpty) 'run_id': reportRunId,
    });
