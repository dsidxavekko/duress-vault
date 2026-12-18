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
) {
    val prefs = sortedMapOf("currency" to "EUR")
    var realAlive = true
    var open: String? = null
    private var clock = 0

    fun unlock(pin: String): ScenarioScreen {
        if (writesUnlockTime) prefs["unlocked_at"] = "${1765000000 + ++clock}"
        return unlockScreen(pin)
    }

    private fun unlockScreen(pin: String): ScenarioScreen = when {
        pin == REAL && realAlive -> { open = "Main 1.2 BTC"; ScenarioScreen("Main 1.2 BTC", "Home[Balance,List]") }
        pin == REAL -> ScenarioScreen(null, "Lock[Pin]", wipedMessage)
        pin == DURESS || pin == PANIC -> {
            if (pin == PANIC && panicWipes) realAlive = false
            if (decoyFlagInPrefs) prefs["lastProfile"] = "1"
            open = "Main 0.01 BTC"
            ScenarioScreen("Main 0.01 BTC", decoyLayout)
        }
        else -> ScenarioScreen(null, "Lock[Pin]", "Wrong PIN")
    }

    fun run(log: ((String) -> Unit)? = null, ignoreStateKeys: List<String> = emptyList()) = runPinScenario(
        realPin = REAL, duressPin = DURESS, panicPin = PANIC,
        unlock = ::unlock, lock = { open = null }, persistentState = { HashMap(prefs) }, log = log,
        ignoreStateKeys = ignoreStateKeys,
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
        assertEquals(9, log.size)
        assertEquals("attempt 1: opened \"Main 1.2 BTC\"", log[0])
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
            pins = pins, reset = {}, unlock = { pin ->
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
        val timing = measureUnlockTiming(pins, reset = {}, unlock = { now += 800_000_000L + (i++ % 5) * 1_000_000L }, clockNanos = { now })
        val out = File(System.getProperty("java.io.tmpdir"), "duress-kotlin-device.log")
        out.writeText(
            "I/DuressCheck: " + FakeApp().run().toReportLine("android", "kt-1") + "\n" +
                "I/DuressCheck: " + timing.toReportLine("android", "kt-1") + "\n",
        )
    }
}
