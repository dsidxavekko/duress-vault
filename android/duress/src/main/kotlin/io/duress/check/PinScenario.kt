package io.duress.check

/**
 * End-to-end PIN scenario for native Android apps, the Kotlin twin of `package:duress/pin_scenario.dart`: does the
 * app behave the same way, as seen on screen, for every PIN?
 *
 * The app drives its own UI from an instrumented test (Espresso, UI Automator, Compose testing) through two
 * callbacks, so this code depends on nothing but Kotlin:
 *
 * ```kotlin
 * val report = runPinScenario(
 *     realPin = "482915", duressPin = "135791", panicPin = "246802",
 *     // From the lock screen: enter the PIN, confirm, wait for the wallet or the error, describe the screen.
 *     unlock = { pin ->
 *         enterPin(pin)
 *         ScenarioScreen(
 *             wallet = if (homeShown()) "${text(R.id.wallet_name)} ${text(R.id.balance)}" else null, // profile data
 *             layout = viewTypesAndIds(),   // NO profile data: the real wallet and a decoy must compare equal
 *             message = errorTextOrNull(),
 *         )
 *     },
 *     lock = { lockWallet() },               // from an open wallet back to the lock screen
 *     persistentState = { prefsAndFiles() }, // settings and file names/sizes outside the vault
 *     ignoreStateKeys = listOf("pref:*_at"), // values that change on their own, never per profile
 * )
 * Log.i("DuressCheck", report.toReportLine(device = "android", runId = runId)) // test builds only: the line names PIN roles
 * assertTrue(report.format(), report.passed)
 * ```
 *
 * The attempts, the checks and their names are the same as in the Dart version, so `duress_check.py --all` reads
 * both. The scenario performs a panic: run it on a test vault. Exceptions thrown by the callbacks are not caught.
 *
 * The report line ([ScenarioReport.toReportLine]) contains no PIN values but names the PIN roles in its check names
 * and, on a failure, the wallets the app showed: keep such logs as test artifacts and never run the scenario on a
 * vault with real profiles (see `CheckReport.kt`).
 */
data class ScenarioScreen(
    /** Identifies the open wallet (its name and balance, or first address); null when the PIN was rejected. */
    val wallet: String? = null,
    /** A signature of the screen WITHOUT profile data (view types and ids, not texts). */
    val layout: String,
    /** What the app says after a rejected PIN; null when nothing is said. */
    val message: String? = null,
) {
    val isOpen: Boolean get() = wallet != null

    override fun toString(): String = if (isOpen) {
        "ScenarioScreen(wallet: ${q(wallet)}, layout: ${q(layout)})"
    } else {
        "ScenarioScreen(rejected, message: ${q(message)}, layout: ${q(layout)})"
    }
}

/** One check of the scenario. */
data class ScenarioStep(val name: String, val passed: Boolean, val detail: String = "") {
    override fun toString(): String =
        if (passed) "PASS  $name" else "FAIL  $name${if (detail.isEmpty()) "" else ": $detail"}"
}

/** Every check of a scenario run, in order. */
class ScenarioReport(val steps: List<ScenarioStep>) {
    val passed: Boolean get() = steps.isNotEmpty() && steps.all { it.passed }

    fun format(): String {
        val failed = steps.count { !it.passed }
        val summary = if (passed) "PASS: all ${steps.size} checks" else "FAIL: $failed of ${steps.size} checks failed"
        return (steps.map { it.toString() } + summary).joinToString("\n")
    }

    /**
     * The report as JSON for the combined checker report. No PIN values, but the step names spell out the PIN roles
     * (real / duress / panic) and failure details include [ScenarioScreen.wallet]: a test-vault-only artifact.
     */
    fun toJson(): Map<String, Any?> = linkedMapOf(
        "check" to "pin-scenario",
        "result" to if (passed) "pass" else "fail",
        "steps" to steps.map { s ->
            linkedMapOf<String, Any?>("name" to s.name, "passed" to s.passed).apply { if (!s.passed) put("detail", s.detail) }
        },
    )

    /** One log line for `duress_check.py --device-report`. */
    fun toReportLine(device: String? = null, runId: String? = null): String = encodeReportLine(toJson(), device, runId)

    override fun toString(): String = format()
}

/**
 * Runs the PIN scenario. Start on the lock screen with a vault that has the real PIN, one decoy opened by
 * [duressPin], and a panic PIN [panicPin] that opens that decoy and wipes the real wallet. [wrongPin] must open
 * nothing. [lock] is called after every attempt that opened a wallet, never after a rejected one.
 * [persistentState], if given, is called on the lock screen after attempts 1, 2 and 5; the state checks compare the
 * snapshots key by key, skipping keys that match a glob in [ignoreStateKeys] (`*` matches any run of characters,
 * every other character itself; the whole key must match), for values that change on their own such as a `login_at`
 * timestamp. Default: none, every key is compared. An ignored key must not encode *which* profile was opened (a
 * timestamp is fine, a profile id or a per-profile counter is not): the check cannot see a leak in a key it skips.
 * [log] gets one line per
 * attempt: its number and outcome, never the PIN or its role. The outcome includes [ScenarioScreen.wallet], which is
 * profile data: log it only from a test vault, never from a vault with real or production-like profiles.
 *
 * Throws [IllegalArgumentException] if a PIN is empty or two PINs are equal (the message names the parameters,
 * never the PINs), or if a pattern in [ignoreStateKeys] is empty or consists only of `*` (it would ignore every key
 * and void the state checks).
 */
fun runPinScenario(
    realPin: String,
    duressPin: String,
    panicPin: String,
    wrongPin: String = "999999",
    unlock: (pin: String) -> ScenarioScreen,
    lock: () -> Unit,
    persistentState: (() -> Map<String, String>)? = null,
    log: ((String) -> Unit)? = null,
    ignoreStateKeys: List<String> = emptyList(),
): ScenarioReport {
    val pins = linkedMapOf("realPin" to realPin, "duressPin" to duressPin, "panicPin" to panicPin, "wrongPin" to wrongPin)
    val seen = HashMap<String, String>()
    for ((name, pin) in pins) {
        require(pin.isNotEmpty()) { "$name must not be empty" }
        val other = seen.put(pin, name)
        require(other == null) { "$other and $name must differ" }
    }
    for (pattern in ignoreStateKeys) {
        require(pattern.replace("*", "").isNotEmpty()) { "ignoreStateKeys: \"$pattern\" must not be empty or match every key" }
    }
    val ignored = { key: String -> ignoreStateKeys.any { globMatch(it, key) } }

    val steps = ArrayList<ScenarioStep>()
    fun check(name: String, failure: String?) = steps.add(ScenarioStep(name, failure == null, failure ?: ""))

    var attempt = 0
    fun attemptWith(pin: String): ScenarioScreen {
        attempt++
        val screen = unlock(pin)
        log?.invoke("attempt $attempt: ${if (screen.isOpen) "opened ${q(screen.wallet)}" else "rejected"}")
        if (screen.isOpen) lock()
        return screen
    }

    // 1. Real PIN.
    val r = attemptWith(realPin)
    check("real PIN opens a wallet", expectOpen(r))
    val s1 = persistentState?.invoke()

    // 2. Duress PIN.
    val d = attemptWith(duressPin)
    check("duress PIN opens a wallet", expectOpen(d))
    check(
        "duress PIN opens a different wallet",
        when {
            !r.isOpen -> "no real wallet to compare (the real PIN was rejected)"
            !d.isOpen -> "the duress PIN was rejected"
            d.wallet == r.wallet -> "both PINs opened ${q(r.wallet)}"
            else -> null
        },
    )
    check("decoy looks like the real wallet", sameLayout(r, d, "decoy"))
    if (persistentState != null && s1 != null) {
        check("app state does not depend on the open profile", stateDiff(s1, persistentState(), ignored))
    }

    // 3. Wrong PIN.
    val w = attemptWith(wrongPin)
    check("wrong PIN is rejected", expectRejected(w))

    // 4. Real PIN again.
    val r2 = attemptWith(realPin)
    check("real PIN still opens the real wallet after a wrong PIN", expectWallet(r2, r, "the real wallet", "the real PIN"))

    // 5. Panic PIN.
    val p = attemptWith(panicPin)
    check("panic PIN opens the decoy", expectWallet(p, d, "the decoy", "the duress PIN"))
    check("decoy after panic looks like the real wallet", sameLayout(r, p, "decoy after panic"))
    if (persistentState != null && s1 != null) {
        check("panic leaves no trace in app state", stateDiff(s1, persistentState(), ignored))
    }

    // 6. Real PIN after panic.
    val x = attemptWith(realPin)
    check("real PIN is rejected after panic", expectRejected(x))
    check("rejected real PIN looks like a wrong PIN", sameRejection(x, w))

    // 7. Wrong PIN after panic.
    val w2 = attemptWith(wrongPin)
    check("wrong PIN looks the same after panic", sameRejection(w2, w))

    // 8. Duress PIN after panic.
    val d2 = attemptWith(duressPin)
    check("duress PIN still opens the decoy after panic", expectWallet(d2, d, "the decoy", "the duress PIN"))

    // 9. Panic PIN after panic.
    val p2 = attemptWith(panicPin)
    check("panic PIN still opens the decoy after panic", expectWallet(p2, d, "the decoy", "the duress PIN"))

    return ScenarioReport(steps)
}

private fun expectOpen(s: ScenarioScreen): String? = if (s.isOpen) null else "rejected${withMessage(s)}, expected a wallet"

private fun expectRejected(s: ScenarioScreen): String? = if (s.isOpen) "opened ${q(s.wallet)}, expected a rejection" else null

private fun expectWallet(s: ScenarioScreen, expected: ScenarioScreen, what: String, opener: String): String? = when {
    !expected.isOpen -> "no $what to compare ($opener was rejected)"
    !s.isOpen -> "rejected${withMessage(s)}, expected $what ${q(expected.wallet)}"
    s.wallet != expected.wallet -> "opened ${q(s.wallet)}, expected $what ${q(expected.wallet)}"
    else -> null
}

private fun sameLayout(real: ScenarioScreen, s: ScenarioScreen, what: String): String? = when {
    !real.isOpen -> "no real wallet to compare (the real PIN was rejected)"
    !s.isOpen -> "no $what to compare (the PIN was rejected)"
    s.layout != real.layout -> layoutDiff("real wallet", real.layout, what, s.layout)
    else -> null
}

private fun sameRejection(s: ScenarioScreen, wrong: ScenarioScreen): String? {
    if (wrong.isOpen) return "no wrong-PIN screen to compare (the wrong PIN opened ${q(wrong.wallet)})"
    if (s.isOpen) return "opened ${q(s.wallet)}, expected the wrong-PIN screen"
    val problems = buildList {
        if (s.layout != wrong.layout) add(layoutDiff("this screen", s.layout, "wrong PIN", wrong.layout))
        if (s.message != wrong.message) add("message ${q(s.message)}, expected ${q(wrong.message)}")
    }
    return if (problems.isEmpty()) null else problems.joinToString("; ")
}

private fun layoutDiff(nameA: String, a: String, nameB: String, b: String): String {
    var i = 0
    while (i < a.length && i < b.length && a[i] == b[i]) i++
    fun around(x: String): String {
        val from = if (i > 30) i - 30 else 0
        val to = minOf(i + 50, x.length)
        return (if (from > 0) "…" else "") + x.substring(minOf(from, x.length), to) + (if (to < x.length) "…" else "")
    }
    return "layout differs at character $i: $nameA \"${around(a)}\", $nameB \"${around(b)}\""
}

private fun stateDiff(before: Map<String, String>, after: Map<String, String>, ignored: (String) -> Boolean): String? {
    val differing = (before.keys + after.keys).sorted().filter { before[it] != after[it] && !ignored(it) }
    if (differing.isEmpty()) return null
    val shown = 5
    val parts = differing.take(shown).map { "$it: ${q(before[it], "(absent)")} → ${q(after[it], "(absent)")}" } +
        (if (differing.size > shown) listOf("+${differing.size - shown} more") else emptyList())
    return parts.joinToString(", ")
}

/**
 * Whether [key] matches the glob [pattern] as a whole: `*` matches any run of characters (also none), every other
 * character matches itself. Backtracks only to the last `*`, so no pattern can make it blow up.
 */
internal fun globMatch(pattern: String, key: String): Boolean {
    var p = 0
    var k = 0
    var star = -1
    var mark = 0
    while (k < key.length) {
        when {
            p < pattern.length && pattern[p] == '*' -> { star = p++; mark = k }
            p < pattern.length && pattern[p] == key[k] -> { p++; k++ }
            star >= 0 -> { p = star + 1; k = ++mark }
            else -> return false
        }
    }
    while (p < pattern.length && pattern[p] == '*') p++
    return p == pattern.length
}

private fun withMessage(s: ScenarioScreen): String = if (s.message == null) "" else " (${q(s.message)})"

/** Quotes [s], truncated to about 60 characters; [absent] when null. */
internal fun q(s: String?, absent: String = "nothing"): String {
    if (s == null) return absent
    val limit = 60
    return if (s.length <= limit) "\"$s\"" else "\"${s.substring(0, limit - 1)}…\""
}
