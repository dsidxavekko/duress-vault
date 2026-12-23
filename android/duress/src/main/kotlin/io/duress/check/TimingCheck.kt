package io.duress.check

import kotlin.math.abs
import kotlin.math.floor
import kotlin.math.min
import kotlin.math.sign
import kotlin.math.sqrt
import java.util.Locale
import kotlin.random.Random

/**
 * App-level unlock timing check for native Android apps, the Kotlin twin of `package:duress/timing_check.dart`:
 * does the time from "PIN confirmed" to "screen shown" reveal which kind of PIN was entered?
 *
 * Every outcome (real, duress, panic, wrong) is measured [measureUnlockTiming]'s `samples` times in one shuffled
 * order, and every pair of outcomes is compared with Welch's t after cropping stalled samples (above the 90th
 * percentile of both samples together), as dudect does; `|t| >= 4.5` fails.
 *
 * ```kotlin
 * val report = measureUnlockTiming(
 *     pins = linkedMapOf("real" to real, "duress" to duress, "panic" to panic, "wrong" to "999999"),
 *     reset = { restoreTestVault(); showLockScreen() }, // the panic wipes: start every sample from the same state
 *     prepare = { pin -> enterPin(pin) },               // typing is not measured
 *     unlock = { confirmAndWaitForResult() },
 *     shown = { openWalletNameOrNull() },               // null on the lock screen
 *     // What each PIN must open: a sample that did something else stops the measurement.
 *     expected = mapOf("real" to "Savings", "duress" to "Everyday", "panic" to "Everyday", "wrong" to null),
 * )
 * Log.i("DuressCheck", report.toReportLine(device = "android", runId = runId)) // test builds only: the line names PIN roles
 * assertTrue(report.format(), report.passed)
 * ```
 */

/** Welch's t of two samples: positive when [a]'s mean is larger. */
fun welchT(a: List<Double>, b: List<Double>): Double {
    require(a.size >= 2) { "a needs at least 2 values" }
    require(b.size >= 2) { "b needs at least 2 values" }
    requireFinite(a, "a")
    requireFinite(b, "b")
    val (ma, va) = meanVar(a)
    val (mb, vb) = meanVar(b)
    val se = sqrt(va / a.size + vb / b.size)
    if (se == 0.0) return if (ma == mb) 0.0 else if (ma > mb) Double.POSITIVE_INFINITY else Double.NEGATIVE_INFINITY
    return (ma - mb) / se
}

private fun meanVar(xs: List<Double>): Pair<Double, Double> {
    val mean = xs.sum() / xs.size
    val variance = xs.sumOf { (it - mean) * (it - mean) } / (xs.size - 1)
    return mean to variance
}

/** Share of the pooled samples kept by [croppedWelchT]. */
const val TIMING_CROP_KEEP = 0.9

/** [welchT] after dropping values above the 90th percentile of both samples together (stalls, GC pauses). */
fun croppedWelchT(a: List<Double>, b: List<Double>): Double {
    require(a.size >= 2) { "a needs at least 2 values" }
    require(b.size >= 2) { "b needs at least 2 values" }
    requireFinite(a, "a")
    requireFinite(b, "b")
    val pooled = (a + b).sorted()
    val limit = pooled[min(floor(pooled.size * TIMING_CROP_KEEP).toInt(), pooled.size - 1)]
    val ca = a.filter { it <= limit }
    val cb = b.filter { it <= limit }
    return if (ca.size < 2 || cb.size < 2) welchT(a, b) else welchT(ca, cb)
}

/** The upper median (the middle value of the sorted list, the higher one for an even count). */
fun median(xs: List<Double>): Double {
    require(xs.isNotEmpty()) { "xs must not be empty" }
    val sorted = xs.sorted()
    return sorted[sorted.size / 2]
}

/** A NaN or infinite duration would turn t into NaN, which every comparison treats as false: the report could then
 * pass, or fail to encode. Refuse it instead. */
private fun requireFinite(xs: List<Double>, name: String) =
    require(xs.all { it.isFinite() }) { "$name values must be finite" }

const val DEFAULT_TIMING_THRESHOLD = 4.5

/** t between outcomes [a] and [b] (positive when [a] is slower). */
data class TimingPair(val a: String, val b: String, val t: Double) {
    override fun toString(): String = "t($a vs $b) = ${signed(t)}"
}

/** Durations in milliseconds per outcome label (label order = insertion order) and the verdict over them. */
class TimingReport(
    val millis: Map<String, List<Double>>,
    val threshold: Double = DEFAULT_TIMING_THRESHOLD,
    /** What makes this measurement weaker than it could be. They do not change the result. */
    val notes: List<String> = emptyList(),
) {
    val pairs: List<TimingPair>
        get() {
            val labels = millis.keys.toList()
            return buildList {
                for (i in labels.indices) for (j in i + 1 until labels.size) {
                    add(TimingPair(labels[i], labels[j], croppedWelchT(millis.getValue(labels[i]), millis.getValue(labels[j]))))
                }
            }
        }

    /** The pair with the largest |t| (the first on ties). */
    val worst: TimingPair
        get() {
            val all = pairs
            check(all.isNotEmpty()) { "a timing report needs at least 2 outcomes" }
            return all.reduce { w, p -> if (abs(p.t) > abs(w.t)) p else w }
        }

    val passed: Boolean get() = abs(worst.t) < threshold

    fun format(): String {
        val width = millis.keys.maxOf { it.length }
        val w = worst
        val verdict = if (abs(w.t) < threshold) {
            "PASS: largest |t| = ${fmt(abs(w.t), 2)} (${w.a} vs ${w.b}) < $threshold"
        } else {
            "FAIL: largest |t| = ${fmt(abs(w.t), 2)} (${w.a} vs ${w.b}) >= $threshold — the unlock time reveals the outcome"
        }
        return (
            millis.map { (label, xs) -> "${label.padStart(width)}: median ${fmt(median(xs), 1)} ms, n = ${xs.size}" } +
                pairs.map { it.toString() } + notes.map { "NOTE  $it" } + verdict
            ).joinToString("\n")
    }

    /**
     * Medians, sample counts and every pair's t; never the raw durations. No PIN values either, but the JSON is keyed
     * by the outcome labels of `pins` (real / duress / panic / wrong) and so states per-role timing: measure on test
     * vaults only and keep the line as a test artifact.
     */
    fun toJson(): Map<String, Any?> {
        fun pair(p: TimingPair) = linkedMapOf<String, Any?>("a" to p.a, "b" to p.b, "t" to reportT(p.t))
        return linkedMapOf<String, Any?>(
            "check" to "unlock-timing",
            "result" to if (passed) "pass" else "fail",
            "threshold" to threshold,
            "outcomes" to millis.entries.associateTo(LinkedHashMap()) { (label, xs) ->
                label to linkedMapOf<String, Any?>("n" to xs.size, "median_ms" to round3(median(xs)))
            },
            "pairs" to pairs.map { pair(it) },
            "worst" to pair(worst),
        ).apply { if (notes.isNotEmpty()) put("notes", notes) }
    }

    /** One log line for `duress_check.py --device-report`. */
    fun toReportLine(device: String? = null, runId: String? = null): String = encodeReportLine(toJson(), device, runId)

    override fun toString(): String = format()
}

private fun round3(x: Double): Double = Math.round(x * 1000) / 1000.0

/**
 * JSON has no infinity: an infinite t is reported as ±1e9, far above any threshold. A finite t keeps full precision:
 * the checker applies the threshold to it, so a rounded value could turn a pass just below the threshold into a fail.
 */
private fun reportT(t: Double): Double = if (t.isFinite()) t else t.sign * 1e9

/** Locale-independent: a comma decimal separator would not match the Dart output or the docs. */
private fun fmt(x: Double, digits: Int): String = String.format(Locale.ROOT, "%.${digits}f", x)

private fun signed(t: Double): String = (if (t >= 0) "+" else "") + fmt(t, 2)

/**
 * Measures the app's unlock time for every outcome in [pins] (label → PIN, at least 2), [samples] times each, in one
 * order shuffled with [seed]. Before each sample [reset] brings the app back to the same state (a fresh test vault,
 * the lock screen) and [prepare], if given, types the PIN without confirming; the clock then runs only around
 * [unlock], which confirms the PIN and returns once the result is on screen. Without [prepare] the noise of typing can
 * hide a real difference, and the report says so. [clockNanos] is for tests.
 *
 * [shown] is called after every sample and is not timed: it identifies the open wallet (its name and balance, for
 * example), or returns null when the PIN was rejected. The result must equal `expected[label]`; otherwise the sample did
 * not measure what its label says (a [reset] that does not restore the vault, for example) and the call ends with an
 * [IllegalStateException] that names the label, never the PIN. [expected] needs exactly the labels of [pins].
 */
fun measureUnlockTiming(
    pins: Map<String, String>,
    reset: () -> Unit,
    unlock: (pin: String) -> Unit,
    shown: () -> String?,
    expected: Map<String, String?>,
    prepare: ((pin: String) -> Unit)? = null,
    samples: Int = 30,
    seed: Long = 0x2545f491,
    threshold: Double = DEFAULT_TIMING_THRESHOLD,
    onSample: ((label: String, index: Int, total: Int, ms: Double) -> Unit)? = null,
    clockNanos: () -> Long = System::nanoTime,
): TimingReport {
    require(pins.size >= 2) { "pins needs at least 2 outcomes" }
    require(samples >= 2) { "samples must be at least 2" }
    val seen = HashMap<String, String>()
    for ((label, pin) in pins) {
        val other = seen.put(pin, label)
        require(other == null) { "\"$other\" and \"$label\" share the same PIN" }
    }
    require(expected.keys == pins.keys) { "expected needs the same labels as pins" }
    val order = pins.keys.flatMap { label -> List(samples) { label } }.toMutableList()
    order.shuffle(Random(seed))
    val millis = pins.keys.associateWithTo(LinkedHashMap()) { ArrayList<Double>() }
    for ((index, label) in order.withIndex()) {
        val pin = pins.getValue(label)
        reset()
        prepare?.invoke(pin)
        val start = clockNanos()
        unlock(pin)
        val ms = (clockNanos() - start) / 1e6
        val wallet = shown()
        check(wallet == expected[label]) {
            fun describe(w: String?) = if (w == null) "a rejection" else "\"$w\""
            "sample ${index + 1} ($label) showed ${describe(wallet)}, expected ${describe(expected[label])}: " +
                "does reset restore the vault?"
        }
        millis.getValue(label).add(ms)
        onSample?.invoke(label, index, order.size, ms)
    }
    return TimingReport(
        millis,
        threshold,
        if (prepare == null) {
            listOf("no prepare: typing the PIN is part of the measured time and can hide a difference")
        } else {
            emptyList()
        },
    )
}
