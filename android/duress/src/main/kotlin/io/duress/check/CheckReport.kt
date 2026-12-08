package io.duress.check

/**
 * Machine-readable report lines for the integration checker's device parts, the Kotlin twin of
 * `package:duress/check_report.dart`.
 *
 * [runPinScenario] and [measureUnlockTiming] run on a device, inside the app's instrumented tests; the static scan
 * (`tools/duress-check`) runs on the developer's machine. Each device part prints its result as one log line
 *
 * ```text
 * duress-check-report: {"format":1,"check":"pin-scenario","result":"pass",...}
 * ```
 *
 * and `duress_check.py --all --device-report <log>` joins those lines from the saved test output (`adb logcat`, or
 * the Gradle test output) with the static scan.
 *
 * The lines contain no PIN values, but they are not free of profile metadata: they carry the outcome *roles*
 * (real / duress / panic / wrong) in the check names and timing labels, the per-role timing statistics, and (on a
 * failure) the wallet descriptions the app's callbacks returned. A line therefore says that a duress and a panic PIN
 * exist and how each behaves. Produce them from test vaults only, never on a vault with real or production-like
 * profiles, and treat the saved logs as test artifacts.
 */

/** Marks a report line in the test output; `duress_check.py` finds it anywhere in a line (logcat prefixes are fine). */
const val REPORT_LINE_PREFIX = "duress-check-report: "

/** Version of the JSON in report lines; `duress_check.py` refuses versions it does not know. */
const val REPORT_FORMAT = 1

/**
 * `prefix + JSON` on one line. [json] gets `format` added in front, and `device` and `run_id` when given. [runId]
 * identifies the test run (pass the value given to `duress_check.py --run-id`, e.g. from
 * `InstrumentationRegistry.getArguments().getString("duressCheckRunId")`), so an old log cannot be reused.
 */
fun encodeReportLine(json: Map<String, Any?>, device: String? = null, runId: String? = null): String {
    val all = LinkedHashMap<String, Any?>()
    all["format"] = REPORT_FORMAT
    all.putAll(json)
    if (device != null) all["device"] = device
    if (!runId.isNullOrEmpty()) all["run_id"] = runId
    return REPORT_LINE_PREFIX + toJson(all)
}

/** Minimal JSON writer for report lines: maps, lists, strings, numbers, booleans and null. */
internal fun toJson(value: Any?): String = StringBuilder().also { writeJson(it, value) }.toString()

private fun writeJson(out: StringBuilder, v: Any?) {
    when (v) {
        null -> out.append("null")
        is String -> writeString(out, v)
        is Boolean -> out.append(v)
        is Int, is Long -> out.append(v)
        is Double -> {
            require(v.isFinite()) { "JSON has no NaN or infinity" }
            out.append(v.toString()) // "799.5", "1.0E9": both valid JSON
        }
        is Number -> writeJson(out, v.toDouble())
        is Map<*, *> -> {
            out.append('{')
            var first = true
            for ((k, x) in v) {
                if (!first) out.append(',')
                first = false
                writeString(out, k.toString())
                out.append(':')
                writeJson(out, x)
            }
            out.append('}')
        }
        is Iterable<*> -> {
            out.append('[')
            var first = true
            for (x in v) {
                if (!first) out.append(',')
                first = false
                writeJson(out, x)
            }
            out.append(']')
        }
        else -> writeString(out, v.toString())
    }
}

private fun writeString(out: StringBuilder, s: String) {
    out.append('"')
    for (c in s) {
        when {
            c == '"' -> out.append("\\\"")
            c == '\\' -> out.append("\\\\")
            c == '\n' -> out.append("\\n")
            c == '\r' -> out.append("\\r")
            c == '\t' -> out.append("\\t")
            c < ' ' -> out.append(String.format(java.util.Locale.ROOT, "\\u%04x", c.code))
            else -> out.append(c)
        }
    }
    out.append('"')
}
