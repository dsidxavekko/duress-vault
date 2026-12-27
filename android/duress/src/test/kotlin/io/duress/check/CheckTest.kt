package io.duress.check

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/** A fake app with a vault behind a lock screen; flags plant the bugs the scenario must find. */
private class FakeApp(
    val panicWipes: Boolean = true,
    val wipedMessage: String = "Wrong PIN",
    val decoyLayout: String = "Home[Balance,List]",
    val decoyFlagInPrefs: Boolean = false,
    val writesUnlockTime: Boolean = false, // not a bug: the same for every profile
    val realLeavesTrace: Boolean = false,
    val panicMessage: String? = null,
    val lateLayout: String = "", // added from the second time the same PIN opens the wallet
    val secondPanicBreaksDecoy: Boolean = false,
    val panicOnlyInMemory: Boolean = false,
    val leftoverAfterRejection: Boolean = false,
) {
    private val opened = HashSet<String>()
    private var panics = 0
    val prefs = sortedMapOf("currency" to "EUR")
    var realAlive = true
    var realSettings = emptyMap<String, String>()
    var decoySettings = emptyMap<String, String>()
    var open: String? = null
    private var clock = 0

    fun unlock(pin: String): ScenarioScreen {
        if (writesUnlockTime) prefs["unlocked_at"] = "${1765000000 + ++clock}"
        if (pin == PANIC) panics++
        if (pin == DURESS && secondPanicBreaksDecoy && panics > 1) return ScenarioScreen(null, "Lock[Pin]", "Wrong PIN")
        val screen = unlockScreen(pin)
        if (!screen.isOpen) {
            if (leftoverAfterRejection && panics > 0) prefs["retry"] = "1"
            return screen
        }
        if (realLeavesTrace && pin == REAL) prefs["real_opened"] = "1"
        val late = if (opened.add(pin)) "" else lateLayout
        return screen.copy(layout = screen.layout + late, message = if (pin == PANIC) panicMessage else null)
    }

    fun restart() {
        if (panicOnlyInMemory) realAlive = true
    }

    private fun unlockScreen(pin: String): ScenarioScreen = when {
        pin == REAL && realAlive -> { open = "Main 1.2 BTC"; ScenarioScreen("Main 1.2 BTC", "Home[Balance,List]", settings = realSettings) }
        pin == REAL -> ScenarioScreen(null, "Lock[Pin]", wipedMessage)
        pin == DURESS || pin == PANIC -> {
            if (pin == PANIC && panicWipes) realAlive = false
            if (decoyFlagInPrefs) prefs["lastProfile"] = "1"
            open = "Main 0.01 BTC"
            ScenarioScreen("Main 0.01 BTC", decoyLayout, settings = decoySettings)
        }
        else -> ScenarioScreen(null, "Lock[Pin]", "Wrong PIN")
    }

    fun run(
        log: ((String) -> Unit)? = null,
        ignoreStateKeys: List<String> = emptyList(),
        withRestart: Boolean = false,
        baseline: ScenarioScreen? = null,
        baselineState: Map<String, String>? = null,
    ) = runPinScenario(
        realPin = REAL, duressPin = DURESS, panicPin = PANIC,
        unlock = ::unlock, lock = { open = null }, persistentState = { HashMap(prefs) }, log = log,
        ignoreStateKeys = ignoreStateKeys,
        restart = if (withRestart) ::restart else null, baseline = baseline, baselineState = baselineState,
    )

    companion object {
        const val REAL = "482915"
        const val DURESS = "135791"
        const val PANIC = "246802"
    }
}

class PinScenarioTest {
    private fun failed(r: ScenarioReport) = r.steps.filter { !it.passed }.map { it.name }.toSet()

    @Test
    fun cleanAppPassesAllFifteenChecks() {
        val r = FakeApp().run()
        assertTrue(r.format(), r.passed)
        assertEquals(15, r.steps.size)
        assertTrue(r.format().endsWith("PASS: all 15 checks"))
    }

    @Test
    fun logNamesNeitherPinNorRole() {
        val log = ArrayList<String>()
        FakeApp().run(log::add)
        assertEquals(10, log.size)
        assertEquals("attempt 1: opened \"Main 0.01 BTC\"", log[0])
        assertEquals("attempt 2: opened \"Main 1.2 BTC\"", log[1])
        assertEquals("attempt 3: rejected", log[2])
        for (line in log) for (bad in listOf("real", "duress", "panic", "wrong", FakeApp.REAL, FakeApp.PANIC)) {
            assertFalse(line, line.contains(bad))
        }
    }

    @Test
    fun plantedBugsAreFound() {
        assertEquals(
            setOf("real PIN is rejected after panic", "rejected real PIN looks like a wrong PIN"),
            failed(FakeApp(panicWipes = false).run()),
        )
        assertEquals(setOf("rejected real PIN looks like a wrong PIN"), failed(FakeApp(wipedMessage = "Wallet removed").run()))
        assertEquals(
            setOf("decoy looks like the real wallet", "decoy after panic looks like the real wallet"),
            failed(FakeApp(decoyLayout = "Home[Balance]").run()),
        )
        assertEquals(
            setOf("app state does not depend on the open profile", "panic leaves no trace in app state"),
            failed(FakeApp(decoyFlagInPrefs = true).run()),
        )
    }

    @Test
    fun bugsThatNeedEveryAttemptAndEverySnapshotAreFound() {
        val traced = FakeApp(realLeavesTrace = true).run()
        assertEquals(stateChecks, failed(traced))
        for (s in traced.steps.filter { !it.passed }) assertEquals("real_opened: (absent) → \"1\"", s.detail)
        assertEquals(
            setOf(
                "panic PIN opens the decoy", "decoy after panic looks like the real wallet",
                "panic PIN still opens the decoy after panic",
            ),
            failed(FakeApp(panicMessage = "Real wallet erased").run()),
        )
        assertEquals(
            setOf(
                "real PIN still opens the real wallet after a wrong PIN", "duress PIN still opens the decoy after panic",
                "panic PIN still opens the decoy after panic",
            ),
            failed(FakeApp(lateLayout = ",Tip").run()),
        )
        assertEquals(
            setOf("panic PIN still opens the decoy after panic"),
            failed(FakeApp(secondPanicBreaksDecoy = true).run()),
        )
        assertEquals(setOf("panic leaves no trace in app state"), failed(FakeApp(leftoverAfterRejection = true).run()))
    }

    @Test
    fun nothingToCompareFailsBothStateChecks() {
        assertEquals(stateChecks, failed(FakeApp().apply { prefs.clear() }.run()))
        assertEquals(stateChecks, failed(FakeApp().run(ignoreStateKeys = listOf("c*y"))))
    }

    @Test
    fun aPanicThatIsLostOnRestartIsFound() {
        assertTrue(FakeApp(panicOnlyInMemory = true).run().passed)
        val r = FakeApp(panicOnlyInMemory = true).run(withRestart = true)
        // The restart brought the real wallet back; nothing else changes.
        assertEquals(setOf("real PIN is rejected after a restart"), failed(r))
        val good = FakeApp().run(withRestart = true)
        assertTrue(good.format(), good.passed)
        assertEquals(16, good.steps.size)
    }

    @Test
    fun anInstallWithoutADecoyIsCompared() {
        val home = ScenarioScreen("Test 0 BTC", "Home[Balance,List]")
        val good = FakeApp().run(baseline = home, baselineState = mapOf("currency" to "EUR"))
        assertTrue(good.format(), good.passed)
        assertEquals(
            setOf("wallet looks like one without a decoy"),
            failed(FakeApp().run(baseline = home.copy(layout = "Home[Balance,List,Backup]"))),
        )
        assertEquals(stateChecks, failed(FakeApp().run(baselineState = mapOf("currency" to "EUR", "biometrics" to "on"))))
        // Written by the first unlock of any profile: the baseline has it too, so it is no trace.
        val any = FakeApp(realLeavesTrace = true, decoyFlagInPrefs = true)
        any.prefs["real_opened"] = "1"
        assertTrue(any.run(baselineState = mapOf("currency" to "EUR", "real_opened" to "1", "lastProfile" to "1")).passed)
    }

    @Test
    fun aDecoyWithOtherSettingsIsFound() {
        val name = "decoy has the settings of the real wallet"
        val owner = mapOf("currency" to "EUR", "network" to "mainnet")
        fun run(real: Map<String, String>, decoy: Map<String, String>) =
            FakeApp().apply { realSettings = real; decoySettings = decoy }.run()

        val good = run(owner, owner)
        assertTrue(good.format(), good.passed)
        assertEquals(16, good.steps.size)
        assertFalse(good.notes.any { it.startsWith("no settings") })
        val bad = run(owner, owner + ("currency" to "USD"))
        assertEquals(setOf(name), failed(bad))
        assertEquals("real wallet → decoy: currency: \"EUR\" → \"USD\"", bad.steps.first { it.name == name }.detail)
        assertEquals(setOf(name), failed(run(owner, emptyMap())))
        assertEquals(setOf(name), failed(run(emptyMap(), owner)))
    }

    @Test
    fun theReportNamesWhatItCouldNotSee() {
        val r = FakeApp(writesUnlockTime = true).run(ignoreStateKeys = listOf("*_at"))
        assertEquals(
            listOf(
                "ignoreStateKeys \"*_at\" hid 1 state keys: unlocked_at",
                "no restart: a panic that is lost when the app restarts is not seen",
                "no baseline: the wallet was not compared with an install without a decoy",
                "no settings: the currency, language and network of the decoy were not compared with the real wallet",
                "no baselineState: the app state was not compared with an install without a decoy",
            ),
            r.notes,
        )
        assertTrue(r.format(), r.format().contains("\nNOTE  no restart: "))
        assertTrue(r.toReportLine().contains("\"notes\":[\"ignoreStateKeys "))
    }

    private val stateChecks = setOf("app state does not depend on the open profile", "panic leaves no trace in app state")

    @Test
    fun changingTimestampFailsWithoutIgnoreAndPassesWithIt() {
        val failing = FakeApp(writesUnlockTime = true).run()
        assertEquals(stateChecks, failed(failing))
        assertEquals(
            "unlocked_at: \"1765000001\" → \"1765000005\"",
            failing.steps.first { it.name == "panic leaves no trace in app state" }.detail,
        )
        for (globs in listOf(listOf("unlocked_at"), listOf("*_at"), listOf("*lock*"), listOf("u*_*t", "no:match"))) {
            val r = FakeApp(writesUnlockTime = true).run(ignoreStateKeys = globs)
            assertTrue("$globs\n${r.format()}", r.passed)
            assertEquals(15, r.steps.size)
        }
        for (globs in listOf(listOf("unlocked"), listOf("*_a"), listOf("x*"), listOf("pref:unlocked_at"))) {
            assertEquals(globs.toString(), stateChecks, failed(FakeApp(writesUnlockTime = true).run(ignoreStateKeys = globs)))
        }
    }

    @Test
    fun changeInAKeyThatIsNotIgnoredStillFails() {
        val r = FakeApp(writesUnlockTime = true, decoyFlagInPrefs = true).run(ignoreStateKeys = listOf("*_at"))
        assertEquals(stateChecks, failed(r))
        for (s in r.steps.filter { it.name in stateChecks }) {
            assertTrue(s.detail, s.detail.startsWith("lastProfile: "))
            assertFalse(s.detail, s.detail.contains("unlocked_at"))
        }
    }

    @Test
    fun patternsThatIgnoreEveryKeyAreRejected() {
        for (globs in listOf(listOf(""), listOf("*"), listOf("x", "**"))) {
            try {
                FakeApp().run(ignoreStateKeys = globs)
                fail(globs.toString())
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message!!.startsWith("ignoreStateKeys: "))
            }
        }
    }

    @Test
    fun pinsMustDifferAndErrorsNeverShowThem() {
        try {
            runPinScenario("1111", "1111", "2222", unlock = { ScenarioScreen(null, "") }, lock = {})
            fail()
        } catch (e: IllegalArgumentException) {
            assertEquals("realPin and duressPin must differ", e.message)
        }
    }

    @Test
    fun reportLineMatchesTheDartFormat() {
        val line = FakeApp(panicWipes = false).run().toReportLine(device = "android", runId = "42-1")
        assertTrue(line.startsWith("duress-check-report: {\"format\":1,\"check\":\"pin-scenario\",\"result\":\"fail\","))
        assertTrue(line.contains("{\"name\":\"real PIN is rejected after panic\",\"passed\":false,\"detail\":\"opened \\\"Main 1.2 BTC\\\", expected a rejection\"}"))
        assertTrue(line.endsWith(",\"device\":\"android\",\"run_id\":\"42-1\"}"))
    }
}

class TimingCheckTest {
    @Test
    fun welchAndCrop() {
        assertEquals(0.0, welchT(listOf(1.0, 1.0), listOf(1.0, 1.0)), 0.0)
        assertEquals(Double.POSITIVE_INFINITY, welchT(listOf(2.0, 2.0), listOf(1.0, 1.0)), 0.0)
        val a = List(30) { 800.0 + it % 3 }
        val b = List(29) { 800.0 + it % 3 } + 5000.0 // one stall
        assertTrue(kotlin.math.abs(croppedWelchT(a, b)) < 4.5)
        assertEquals(3.0, median(listOf(1.0, 3.0, 2.0, 4.0)), 0.0)
    }

    @Test
    fun nonFiniteSamplesAreRefused() {
        // NaN would make every comparison false: a report with it could pass, or fail to encode.
        val report = TimingReport(
            mapOf("a" to listOf(1.0, 2.0, 3.0), "b" to listOf(1.0, 2.0, 3.0), "c" to listOf(1.0, Double.NaN, 3.0)),
        )
        try {
            report.passed
            fail("NaN must be refused")
        } catch (_: IllegalArgumentException) {
        }
        try {
            welchT(listOf(1.0, Double.POSITIVE_INFINITY), listOf(1.0, 2.0))
            fail("infinity must be refused")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun equalTimesPassAndARevealingOutcomeFails() {
        val pins = linkedMapOf("real" to "1", "duress" to "2", "panic" to "3", "wrong" to "4")
        var now = 0L
        var noise = 0
        fun run(panicExtraMs: Long) = measureUnlockTiming(
            pins = pins, reset = {}, shown = { null }, expected = pins.mapValues { null }, unlock = { pin ->
                now += 800_000_000L + (noise++ % 7) * 1_000_000L + if (pin == "3") panicExtraMs * 1_000_000L else 0L
            }, clockNanos = { now },
        )
        val ok = run(0)
        assertTrue(ok.format(), ok.passed)
        assertEquals(30, ok.millis.getValue("panic").size)
        val bad = run(40)
        assertFalse(bad.format(), bad.passed)
        assertTrue(bad.format(), bad.worst.a == "panic" || bad.worst.b == "panic")
    }

    @Test
    fun aResetThatDoesNotRestoreTheVaultIsAnError() {
        val pins = linkedMapOf("real" to "482915", "panic" to "246802")
        val wallets = mapOf("real" to "Savings", "panic" to "Everyday")
        var realAlive = true
        var open: String? = null
        fun run(restores: Boolean) = measureUnlockTiming(
            pins = pins, reset = { if (restores) realAlive = true },
            unlock = { pin ->
                if (pin == pins["panic"]) realAlive = false
                open = if (pin == pins["real"] && !realAlive) null else wallets[if (pin == pins["real"]) "real" else "panic"]
            },
            shown = { open }, expected = wallets, clockNanos = { 0L },
        )
        assertEquals(listOf("no prepare: typing the PIN is part of the measured time and can hide a difference"), run(true).notes)
        try {
            run(false)
            fail("a real sample that opened nothing must stop the measurement")
        } catch (e: IllegalStateException) {
            assertTrue(e.message!!, e.message!!.contains("(real) showed a rejection, expected \"Savings\""))
            assertFalse(e.message!!, e.message!!.contains(pins.getValue("real")))
        }
        try {
            measureUnlockTiming(pins, {}, {}, shown = { null }, expected = mapOf("real" to null))
            fail("expected must name every label")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun reportLineCarriesNoRawSamplesAndNoInfinity() {
        val r = TimingReport(linkedMapOf("real" to listOf(800.0, 800.0), "wrong" to listOf(900.0, 900.0)))
        val line = r.toReportLine(device = "android")
        assertTrue(line, line.contains("\"t\":-1.0E9"))
        assertTrue(line, line.contains("\"outcomes\":{\"real\":{\"n\":2,\"median_ms\":800.0},\"wrong\":{\"n\":2,\"median_ms\":900.0}}"))
        assertFalse(r.passed)
    }

    /** Rounded to three decimals this t would read 4.500 and fail in the checker although it passed here. */
    @Test
    fun reportLineKeepsTJustBelowTheThresholdAtFullPrecision() {
        fun samples(offsetMicros: Int) = List(30) { i -> (750_000 + offsetMicros + if (i % 2 == 0) -908 else 908) / 1000.0 }
        val r = TimingReport(
            linkedMapOf("real" to samples(1073), "duress" to samples(0), "panic" to samples(0), "wrong" to samples(0)),
        )
        assertTrue(r.format(), r.passed)
        assertTrue(r.format(), kotlin.math.abs(r.worst.t) > 4.4995 && kotlin.math.abs(r.worst.t) < 4.5)
        val line = r.toReportLine(device = "android")
        assertTrue(line, line.contains("\"result\":\"pass\""))
        for (p in r.pairs) assertTrue(line, line.contains("\"t\":${p.t}"))
    }

    /** Writes sample lines for checking with duress_check.py (see docs/DEVELOPMENT.md). */
    @Test
    fun writeSampleDeviceLog() {
        val pins = linkedMapOf("real" to "1", "duress" to "2", "panic" to "3", "wrong" to "4")
        var now = 0L
        var i = 0
        val timing = measureUnlockTiming(
            pins, reset = {}, unlock = { now += 800_000_000L + (i++ % 5) * 1_000_000L },
            shown = { null }, expected = pins.mapValues { null }, prepare = {}, clockNanos = { now },
        )
        val out = File(System.getProperty("java.io.tmpdir"), "duress-kotlin-device.log")
        out.writeText(
            "I/DuressCheck: " + FakeApp().run().toReportLine("android", "kt-1") + "\n" +
                "I/DuressCheck: " + timing.toReportLine("android", "kt-1") + "\n",
        )
    }
}
