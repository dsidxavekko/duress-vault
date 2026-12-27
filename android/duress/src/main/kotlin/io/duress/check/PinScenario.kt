package io.duress.check

/**
 * End-to-end PIN scenario for native Android apps, the Kotlin twin of `package:duress/pin_scenario.dart`: does the
 * app behave the same way, as seen on screen, for every PIN?
 *
 * The app drives its own UI from an instrumented test (Espresso, UI Automator, Compose testing) through a few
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
 *     restart = { restartApp() },            // optional: end the process, start again up to the lock screen
 *     persistentState = { prefsAndFiles() }, // settings; names, sizes and hashes of files outside the vault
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
    /**
     * What the open wallet shows of the owner's choices that a decoy has to share, for example
     * `mapOf("currency" to "EUR", "language" to "uk", "network" to "mainnet")`: read from the screen, not from the
     * settings. A decoy left at the app's defaults looks like one. Empty: not compared.
     */
    val settings: Map<String, String> = emptyMap(),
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
class ScenarioReport(
    val steps: List<ScenarioStep>,
    /** What this run could not see: ignored state keys and optional parts that were not given. They do not change the result. */
    val notes: List<String> = emptyList(),
) {
    val passed: Boolean get() = steps.isNotEmpty() && steps.all { it.passed }

    fun format(): String {
        val failed = steps.count { !it.passed }
        val summary = if (passed) "PASS: all ${steps.size} checks" else "FAIL: $failed of ${steps.size} checks failed"
        return (steps.map { it.toString() } + notes.map { "NOTE  $it" } + summary).joinToString("\n")
    }

    /**
     * The report as JSON for the combined checker report. No PIN values, but the step names spell out the PIN roles
     * (real / duress / panic) and failure details include [ScenarioScreen.wallet]: a test-vault-only artifact.
     */
    fun toJson(): Map<String, Any?> = linkedMapOf<String, Any?>(
        "check" to "pin-scenario",
        "result" to if (passed) "pass" else "fail",
        "steps" to steps.map { s ->
            linkedMapOf<String, Any?>("name" to s.name, "passed" to s.passed).apply { if (!s.passed) put("detail", s.detail) }
        },
    ).apply { if (notes.isNotEmpty()) put("notes", notes) }

    /** One log line for `duress_check.py --device-report`. */
    fun toReportLine(device: String? = null, runId: String? = null): String = encodeReportLine(toJson(), device, runId)

    override fun toString(): String = format()
}

/**
 * Runs the PIN scenario. Start on the lock screen with a vault that has the real PIN, one decoy opened by
 * [duressPin], and a panic PIN [panicPin] that opens that decoy and wipes the real wallet. [wrongPin] must open
 * nothing. [lock] is called after every attempt that opened a wallet, never after a rejected one.
 *
 * The decoy is opened before the real wallet, so the first snapshots have never seen the real profile and a trace that
 * only the real profile leaves is found. Every attempt that opens a wallet is compared in full: wallet, layout and
 * message.
 *
 * [persistentState], if given, is called on the lock screen before the first attempt, after attempts 1 (duress), 2
 * (real) and 5 (panic) and after the last one; the state checks fail when a snapshot is empty and compare the
 * snapshots key by key, skipping keys that match a glob in [ignoreStateKeys] (`*` matches any run of characters,
 * every other character itself; the whole key must match), for values that change on their own such as a `login_at`
 * timestamp. Default: none, every key is compared. An ignored key must not encode *which* profile was opened (a
 * timestamp is fine, a profile id or a per-profile counter is not): the check cannot see a leak in a key it skips. The
 * report names the patterns and the keys they hid.
 * The state is compared with the state before the first unlock, so something that the app writes on the first unlock
 * of *any* profile also fails: one run cannot tell it from a trace of the decoy. Pass [baselineState], the
 * [persistentState] of an install whose vault has no decoy after one unlock and lock, to compare with that instead.
 *
 * [restart], if given, ends the app's process and starts the app again, up to its lock screen; a panic that only sets a
 * flag in memory, or queues the wipe, passes without it. [baseline] is the wallet screen on an install without a decoy;
 * the wallet here must have the same layout and message.
 * When a wallet screen gives [ScenarioScreen.settings], the decoy must show the same ones as the real wallet.
 * [log] gets one line per attempt: its number and outcome, never the PIN or its role. The outcome includes [ScenarioScreen.wallet], which is
 * profile data: log it only from a test vault, never from a vault with real or production-like profiles.
 *
 * Throws [IllegalArgumentException] if a PIN is empty or two PINs are equal (the message names the parameters,
 * never the PINs), if a pattern in [ignoreStateKeys] is empty or consists only of `*` (it would ignore every key
 * and void the state checks), if [baseline] shows no open wallet, or if [baselineState] is given without
 * [persistentState].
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
    restart: (() -> Unit)? = null,
    baseline: ScenarioScreen? = null,
    baselineState: Map<String, String>? = null,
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
    require(baseline == null || baseline.isOpen) { "baseline must show an open wallet" }
    require(baselineState == null || persistentState != null) { "baselineState needs persistentState" }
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

    // Every snapshot, for the emptiness check and the notes.
    val snapshots = ArrayList<Map<String, String>>()
    fun snapshot(): Map<String, String>? = persistentState?.let { take -> HashMap(take()).also { snapshots.add(it) } }

    val before = snapshot()

    // 1. Duress PIN: the real profile has not been opened yet.
    val d = attemptWith(duressPin)
    check("duress PIN opens a wallet", expectOpen(d))
    val decoyState = snapshot()

    // 2. Real PIN.
    val r = attemptWith(realPin)
    check("real PIN opens a wallet", expectOpen(r))
    check(
        "duress PIN opens a different wallet",
        when {
            !r.isOpen -> "no real wallet to compare (the real PIN was rejected)"
            !d.isOpen -> "the duress PIN was rejected"
            d.wallet == r.wallet -> "both PINs opened ${q(r.wallet)}"
            else -> null
        },
    )
    check("decoy looks like the real wallet", sameLook(r, d, "decoy"))
    if (baseline != null) {
        check(
            "wallet looks like one without a decoy",
            if (r.isOpen) {
                lookDiff("without a decoy", baseline, "with a decoy", r)
            } else {
                "no real wallet to compare (the real PIN was rejected)"
            },
        )
    }
    val realState = snapshot()
    // What the state is compared with: an install without a decoy, or else this one before any unlock.
    val reference = baselineState ?: before
    if (reference != null && decoyState != null && realState != null) {
        check(
            "app state does not depend on the open profile",
            nothingCompared(listOf(reference) + snapshots, ignored)
                ?: stateDiff(decoyState, realState, ignored)
                ?: stateDiff(reference, decoyState, ignored),
        )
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
    check("decoy after panic looks like the real wallet", sameLook(r, p, "decoy after panic"))
    val compareSettings = listOf(r, d, p).any { it.settings.isNotEmpty() }
    if (compareSettings) {
        check("decoy has the settings of the real wallet", sameSettings(r, d, "decoy") ?: sameSettings(r, p, "decoy after panic"))
    }
    val panicState = snapshot()

    // 6. Real PIN after panic, and once more after a restart.
    val x = attemptWith(realPin)
    check("real PIN is rejected after panic", expectRejected(x))
    check("rejected real PIN looks like a wrong PIN", sameRejection(x, w))
    if (restart != null) {
        restart()
        check("real PIN is rejected after a restart", sameRejection(attemptWith(realPin), w))
    }

    // 7. Wrong PIN after panic.
    val w2 = attemptWith(wrongPin)
    check("wrong PIN looks the same after panic", sameRejection(w2, w))

    // 8. Duress PIN after panic.
    val d2 = attemptWith(duressPin)
    check("duress PIN still opens the decoy after panic", expectWallet(d2, d, "the decoy", "the duress PIN"))

    // 9. Panic PIN after panic; the decoy must survive that one too.
    val p2 = attemptWith(panicPin)
    val d3Failure = expectWallet(attemptWith(duressPin), d, "the decoy", "the duress PIN")
    check(
        "panic PIN still opens the decoy after panic",
        expectWallet(p2, d, "the decoy", "the duress PIN") ?: d3Failure?.let { "the duress PIN afterwards: $it" },
    )

    val lastState = snapshot()
    if (reference != null && decoyState != null && panicState != null && lastState != null) {
        check(
            "panic leaves no trace in app state",
            nothingCompared(listOf(reference) + snapshots, ignored)
                ?: stateDiff(decoyState, panicState, ignored)
                ?: stateDiff(reference, panicState, ignored)
                ?: stateDiff(decoyState, lastState, ignored),
        )
    }

    val hidden = snapshots.flatMap { it.keys }.filter(ignored).distinct().sorted()
    return ScenarioReport(
        steps,
        buildList {
            if (ignoreStateKeys.isNotEmpty()) {
                add(
                    "ignoreStateKeys ${ignoreStateKeys.joinToString(", ") { q(it) }} hid ${hidden.size} state keys" +
                        if (hidden.isEmpty()) "" else ": ${firstOf(hidden)}",
                )
            }
            if (restart == null) add("no restart: a panic that is lost when the app restarts is not seen")
            if (baseline == null) add("no baseline: the wallet was not compared with an install without a decoy")
            if (!compareSettings) {
                add("no settings: the currency, language and network of the decoy were not compared with the real wallet")
            }
            if (persistentState != null && baselineState == null) {
                add("no baselineState: the app state was not compared with an install without a decoy")
            }
        },
    )
}

private fun expectOpen(s: ScenarioScreen): String? = if (s.isOpen) null else "rejected${withMessage(s)}, expected a wallet"

private fun expectRejected(s: ScenarioScreen): String? = if (s.isOpen) "opened ${q(s.wallet)}, expected a rejection" else null

private fun expectWallet(s: ScenarioScreen, expected: ScenarioScreen, what: String, opener: String): String? = when {
    !expected.isOpen -> "no $what to compare ($opener was rejected)"
    !s.isOpen -> "rejected${withMessage(s)}, expected $what ${q(expected.wallet)}"
    s.wallet != expected.wallet -> "opened ${q(s.wallet)}, expected $what ${q(expected.wallet)}"
    else -> lookDiff("first time", expected, "this time", s)
}

private fun sameLook(real: ScenarioScreen, s: ScenarioScreen, what: String): String? = when {
    !real.isOpen -> "no real wallet to compare (the real PIN was rejected)"
    !s.isOpen -> "no $what to compare (the PIN was rejected)"
    else -> lookDiff("real wallet", real, what, s)
}

/** Null when [s] is open and shows the same settings as the open real wallet [real]. */
private fun sameSettings(real: ScenarioScreen, s: ScenarioScreen, what: String): String? = when {
    !real.isOpen -> "no real wallet to compare (the real PIN was rejected)"
    !s.isOpen -> "no $what to compare (the PIN was rejected)"
    else -> stateDiff(real.settings, s.settings) { false }?.let { "real wallet → $what: $it" }
}

/** Null when two screens have the same layout and message, else what differs. */
private fun lookDiff(nameA: String, a: ScenarioScreen, nameB: String, b: ScenarioScreen): String? {
    val problems = buildList {
        if (a.layout != b.layout) add(layoutDiff(nameA, a.layout, nameB, b.layout))
        if (a.message != b.message) add("message ${q(b.message)}, expected ${q(a.message)}")
    }
    return if (problems.isEmpty()) null else problems.joinToString("; ")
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

/** Why a comparison of [states] would prove nothing (one is empty, or [ignored] hides all of it), else null. */
private fun nothingCompared(states: List<Map<String, String>>, ignored: (String) -> Boolean): String? = when {
    states.any { it.isEmpty() } -> "nothing compared: a snapshot of the app state is empty"
    states.any { s -> s.keys.all(ignored) } -> "nothing compared: ignoreStateKeys hides every key of a snapshot"
    else -> null
}

private fun stateDiff(before: Map<String, String>, after: Map<String, String>, ignored: (String) -> Boolean): String? {
    val differing = (before.keys + after.keys).sorted().filter { before[it] != after[it] && !ignored(it) }
    if (differing.isEmpty()) return null
    return firstOf(differing.map { "$it: ${q(before[it], "(absent)")} → ${q(after[it], "(absent)")}" })
}

/** The first 5 of [items] and the number of the rest. */
private fun firstOf(items: List<String>): String {
    val shown = 5
    return (items.take(shown) + if (items.size > shown) listOf("+${items.size - shown} more") else emptyList()).joinToString(", ")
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
