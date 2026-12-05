package io.duress

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Latency of one hardware HMAC-SHA256 call in the Android Keystore, measured as a chain of sequential calls
 * `h_j = HMAC(key, label || h_(j-1))`. Used to choose how hardware-backed keys can be used on real phones.
 *
 * Measures each backing the device offers (TEE always, StrongBox when the device has it), in two modes:
 * - `reuse`: one `Mac` initialised once, `doFinal` per call (each `doFinal` is one Keystore operation);
 * - `fresh`: `Mac.getInstance` + `init` + `doFinal` per call (what a callback that keeps no state would do).
 *
 * Results go to logcat under the `DuressHw` tag, one line per backing and mode:
 * `device|backing|security_level|mode|calls|median_us|p10_us|p90_us|chain_ms`, where `chain_ms` is the wall time of
 * the whole sequential chain. Run with
 * `./gradlew :duress:connectedAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=io.duress.HardwareLatencyBenchmark`
 * and read `adb logcat -s DuressHw`.
 */
@RunWith(AndroidJUnit4::class)
class HardwareLatencyBenchmark {
    private val label = "duress/bench/hmac".toByteArray()
    private val device = "${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE})"

    private fun ks() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** Returns null when the device refuses this backing (no StrongBox). */
    private fun makeKey(alias: String, strongBox: Boolean): SecretKey? {
        val ks = ks()
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).apply {
            if (strongBox && Build.VERSION.SDK_INT >= 28) setIsStrongBoxBacked(true)
        }.build()
        return try {
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
                .apply { init(spec) }.generateKey()
        } catch (e: StrongBoxUnavailableException) {
            null
        } catch (e: java.security.ProviderException) {
            // Some vendors throw a plain ProviderException instead of StrongBoxUnavailableException.
            if (strongBox) null else throw e
        }
    }

    /** Where the key really lives, as the platform reports it. */
    private fun securityLevel(key: SecretKey): String {
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            .getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "unknown-secure"
                else -> "unknown(${info.securityLevel})"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "secure-hw" else "software"
        }
    }

    /** One chain of [calls] sequential HMACs; returns per-call times in microseconds and the chain wall time. */
    private fun chain(key: SecretKey, calls: Int, fresh: Boolean): Pair<LongArray, Long> {
        val times = LongArray(calls)
        var h = ByteArray(32)
        val reused = if (fresh) null else Mac.getInstance("HmacSHA256").apply { init(key) }
        val start = System.nanoTime()
        for (i in 0 until calls) {
            val t0 = System.nanoTime()
            val mac = reused ?: Mac.getInstance("HmacSHA256").apply { init(key) }
            mac.update(label)
            h = mac.doFinal(h)
            times[i] = (System.nanoTime() - t0) / 1_000
        }
        val chainMs = (System.nanoTime() - start) / 1_000_000
        assertEquals(32, h.size)
        return times to chainMs
    }

    private fun measure(backing: String, strongBox: Boolean, calls: Int) {
        val alias = "duress-hw-bench-$backing"
        val key = makeKey(alias, strongBox)
        if (key == null) {
            Log.i("DuressHw", "$device|$backing|unavailable|-|0|-|-|-|-")
            return
        }
        try {
            val level = securityLevel(key)
            for (fresh in listOf(false, true)) {
                chain(key, 10, fresh) // warm-up
                val (times, chainMs) = chain(key, calls, fresh)
                times.sort()
                fun pct(p: Int) = times[(times.size - 1) * p / 100]
                Log.i(
                    "DuressHw",
                    "$device|$backing|$level|${if (fresh) "fresh" else "reuse"}|$calls|" +
                        "${pct(50)}|${pct(10)}|${pct(90)}|$chainMs",
                )
            }
        } finally {
            ks().deleteEntry(alias)
        }
    }

    @Test
    fun hmacLatency() {
        val pm = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        val hasStrongBox = Build.VERSION.SDK_INT >= 28 &&
            pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        Log.i("DuressHw", "$device|strongbox_feature=$hasStrongBox|sdk=${Build.VERSION.SDK_INT}")
        measure("tee", strongBox = false, calls = 500)
        // StrongBox is a separate, slower chip: fewer calls keep the run short.
        measure("strongbox", strongBox = true, calls = 100)
    }
}
