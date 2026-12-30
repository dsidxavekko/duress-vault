package io.duress

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.Key
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.duress_ffi.CheckOutcome
import uniffi.duress_ffi.CreateConfig
import uniffi.duress_ffi.DuressException
import uniffi.duress_ffi.KdfConfig
import uniffi.duress_ffi.PinProblem
import uniffi.duress_ffi.PinRule
import uniffi.duress_ffi.Profile
import uniffi.duress_ffi.ProfileKind
import uniffi.duress_ffi.Vault
import uniffi.duress_ffi.VaultConfig
import uniffi.duress_ffi.VaultStorage
import uniffi.duress_ffi.bip85MnemonicBytesFromSeed
import uniffi.duress_ffi.checkPins
import uniffi.duress_ffi.checkStorage
import uniffi.duress_ffi.bip85MnemonicFromSeed
import uniffi.duress_ffi.coldcardDecoyIndex
import uniffi.duress_ffi.heapWipingEnabled
import uniffi.duress_ffi.maxSessionRotations
import uniffi.duress_ffi.vaultFileLen
import uniffi.duress_ffi.vaultV2FileLen

/** Runs on a device or emulator: the real Android build of duress-ffi through the Kotlin bindings. */
@RunWith(AndroidJUnit4::class)
class DuressInstrumentedTest {
    private val fast = CreateConfig(KdfConfig(64u, 1u, 1u), 0u)
    private val noDelay = VaultConfig(null, 0uL, allowWithoutDeviceSecret = true)

    private fun b(s: String) = s.toByteArray()
    private fun prof(s: String) = Profile(b(s), b("{}"))

    /** Storage implemented in Kotlin and called back from Rust. */
    class MemStorage : VaultStorage {
        var data: ByteArray? = null
        var stores = 0
        override fun load(): ByteArray? = data
        override fun store(bytes: ByteArray) {
            stores++
            data = bytes.copyOf()
        }
        override fun delete() { data = null }
    }

    private lateinit var st: MemStorage
    private lateinit var vault: Vault
    private var decoy: UInt = 0u

    @Before
    fun setUp() {
        st = MemStorage()
        vault = Vault.withStorage(st, noDelay)
        val admin = vault.create(fast, b("482915"), prof("real"))
        decoy = admin.addDecoy(b("1379"), prof("decoy"))
        admin.addPanic(b("0000"), decoy, emptyList())
    }

    private fun secretOf(pin: String) = String(vault.unlock(b(pin)).profile().secret)

    private inline fun <reified T : Throwable> assertThrows(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            assertTrue("expected ${T::class.simpleName}, got $e", e is T)
            return
        }
        throw AssertionError("expected ${T::class.simpleName}")
    }

    @Test
    fun v2MigrationAndSessionPinChange() {
        var decoySession = vault.unlock(b("1379"))
        decoySession.setSettings(b("{\"fiat\":\"EUR\"}"))
        val key = decoySession.blobKey()
        val name = decoySession.blobName("wallet.db")
        assertThrows<DuressException> { decoySession.upgradeToV2() } // only the primary migrates
        assertThrows<DuressException> { decoySession.changePin(b("2468")) } // v1 has no session PIN change
        assertEquals(vaultFileLen(), st.data!!.size.toULong())

        vault.unlock(b("482915")).upgradeToV2()
        assertEquals(vaultV2FileLen(), st.data!!.size.toULong())

        decoySession = vault.unlock(b("1379"))
        for (taken in listOf("482915", "0000", "1379")) {
            assertThrows<DuressException.PinInUse> { decoySession.changePin(b(taken)) }
        }
        decoySession.changePin(b("2468"))
        assertThrows<DuressException.InvalidPin> { vault.unlock(b("1379")) }
        val reopened = Vault.withStorage(st, noDelay).unlock(b("2468"))
        assertEquals("{\"fiat\":\"EUR\"}", String(reopened.profile().settings))
        assertTrue(reopened.blobKey().contentEquals(key))
        assertEquals(name, reopened.blobName("wallet.db"))
        assertEquals("decoy", secretOf("0000")) // the panic PIN still opens the decoy
    }

    @Test
    fun sessionPinChangesAreLimitedUntilAPrimaryUnlock() {
        val st = MemStorage()
        val vault = Vault.withStorage(st, noDelay)
        vault.create(CreateConfig(fast.kdf, 3u), b("482915"), prof("real")).addDecoy(b("1379"), prof("decoy"))
        vault.unlock(b("482915")).upgradeToV2()
        val limit = maxSessionRotations().toInt()
        assertEquals(5, limit)

        // The session's own PIN is "in use": it uses up the limit but never counts toward auto-wipe.
        var decoySession = vault.unlock(b("1379"))
        repeat(limit) { assertThrows<DuressException.PinInUse> { decoySession.changePin(b("1379")) } }
        val before = st.data!!.copyOf()
        assertThrows<DuressException.PinChangeLimit> { decoySession.changePin(b("2000")) }
        assertTrue(st.data!!.contentEquals(before))
        // A decoy unlock does not reset the limit.
        assertThrows<DuressException.PinChangeLimit> { vault.unlock(b("1379")).changePin(b("2000")) }

        // Nothing was wiped; the primary unlock resets the limit.
        assertEquals("real", String(vault.unlock(b("482915")).profile().secret))
        decoySession = vault.unlock(b("1379"))
        for (i in 0 until limit) decoySession.changePin(b("200$i"))
        assertThrows<DuressException.PinChangeLimit> { decoySession.changePin(b("3000")) }
        vault.unlock(b("482915"))
        decoySession.changePin(b("3000"))
        assertEquals("decoy", String(vault.unlock(b("3000")).profile().secret))
    }

    @Test
    fun wipeClearsTheHandle() {
        val session = vault.unlock(b("1379"))
        session.wipe()
        assertThrows<DuressException.Wiped> { session.profile() }
        val admin = vault.openAdmin(b("482915"))
        admin.wipe()
        assertThrows<DuressException.Wiped> { admin.profiles() }
        assertEquals("decoy", secretOf("1379"))
        val seed = ByteArray(64) { 0x42 }
        assertTrue(bip85MnemonicBytesFromSeed(seed, 12u, 1u).contentEquals(bip85MnemonicFromSeed(seed, 12u, 1u).toByteArray()))
        assertTrue(heapWipingEnabled())
    }

    @Test
    fun decoysNeedADeviceSecretUnlessAllowed() {
        val admin = Vault.withStorage(MemStorage(), VaultConfig(null, 0uL)).create(fast, b("482915"), prof("real"))
        assertThrows<DuressException.InvalidArgument> { admin.addDecoy(b("1379"), prof("decoy")) }
    }

    @Test
    fun primaryDecoyAndWrongPin() {
        assertEquals("real", secretOf("482915"))
        assertEquals("decoy", secretOf("1379"))
        assertThrows<DuressException.InvalidPin> { vault.unlock(b("9999")) }
        assertEquals(vaultFileLen().toInt(), st.data!!.size)
    }

    @Test
    fun panicWipesRealProfile() {
        assertEquals("decoy", secretOf("0000"))
        assertThrows<DuressException.InvalidPin> { vault.unlock(b("482915")) }
        assertEquals("decoy", secretOf("1379"))
    }

    @Test
    fun managementOnlyWithPrimaryPin() {
        assertThrows<DuressException.InvalidPin> { vault.openAdmin(b("1379")) }
        val kinds = vault.openAdmin(b("482915")).profiles().map { it.kind }.toSet()
        assertEquals(setOf(ProfileKind.DECOY, ProfileKind.PANIC), kinds)
    }

    private class DeviceKeyMissing : Exception("a vault exists, but its device key was not found")

    /** The device-secret recipe from docs/INTEGRATION.md §1 (without the StrongBox fallback), on its own alias. */
    private object TestDeviceSecret {
        const val ALIAS = "c7-test"

        /** Stands in for the Keystore's `getKey` in tests that make it fail. */
        var readKey: (KeyStore) -> Key? = { it.getKey(ALIAS, null) }

        @Synchronized
        fun get(vaultFile: File): ByteArray {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (readKey(ks) == null) {
                if (vaultFile.exists()) throw DeviceKeyMissing()
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").apply {
                    init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).setKeySize(256).build())
                }.generateKey()
            }
            return Mac.getInstance("HmacSHA256").apply { init(readKey(ks)) }
                .doFinal("duress/v1/device-secret".toByteArray())
        }

        @Synchronized
        fun isSoftwareOnly(): Boolean {
            val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(ALIAS, null) as SecretKey
            val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo
            return if (Build.VERSION.SDK_INT >= 31) info.securityLevel == KeyProperties.SECURITY_LEVEL_SOFTWARE
            else @Suppress("DEPRECATION") !info.isInsideSecureHardware
        }

        fun delete() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS)
    }

    /** The device-secret recipe from docs/INTEGRATION.md, checked on a real Android Keystore. */
    @Test
    fun keystoreDeviceSecretBindsTheFile() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File(ctx.filesDir, "c7").apply { delete() }
        TestDeviceSecret.delete()

        val secret = TestDeviceSecret.get(file)
        assertEquals(32, secret.size)
        assertTrue("device secret must be stable", secret.contentEquals(TestDeviceSecret.get(file)))
        // Only that the level can be read: an emulator may keep the key in software.
        Log.i("Duress", "device key in software only: ${TestDeviceSecret.isSoftwareOnly()}")

        Vault.withFile(file.path, VaultConfig(secret, 0uL)).create(fast, b("2580"), prof("real"))
        assertEquals(vaultFileLen().toLong(), file.length())
        assertEquals("real", String(Vault.withFile(file.path, VaultConfig(secret, 0uL)).unlock(b("2580")).profile().secret))
        // A copy of the file is useless without the Keystore key.
        assertThrows<DuressException.Corrupt> { Vault.withFile(file.path, noDelay).unlock(b("2580")) }

        file.delete()
        TestDeviceSecret.delete()
    }

    /**
     * A Keystore error that passes must not cost the user the vault: the key stays, and the next unlock works. Only a
     * missing key counts as lost, and an existing vault never gets a new one.
     */
    @Test
    fun passingKeystoreErrorKeepsTheKey() {
        val file = File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "c7-key").apply { delete() }
        fun secret() = TestDeviceSecret.get(file)
        fun open() = String(Vault.withFile(file.path, VaultConfig(secret(), 0uL)).unlock(b("2580")).profile().secret)
        val readKey = TestDeviceSecret.readKey
        TestDeviceSecret.delete()
        try {
            Vault.withFile(file.path, VaultConfig(secret(), 0uL)).create(fast, b("2580"), prof("real"))
            var failures = 1
            TestDeviceSecret.readKey = { ks ->
                if (failures-- > 0) throw UnrecoverableKeyException("Keystore is busy") else readKey(ks)
            }
            assertThrows<UnrecoverableKeyException> { open() }
            assertEquals("real", open())

            TestDeviceSecret.delete()
            assertThrows<DeviceKeyMissing> { open() }
            assertThrows<DeviceKeyMissing> { open() } // the failed call created nothing
            assertTrue(file.exists())
        } finally {
            TestDeviceSecret.readKey = readKey
            TestDeviceSecret.delete()
            file.delete()
        }
    }

    /**
     * Many first calls at once (threads, isolates) must agree on one key. Without the recipe's synchronisation each
     * caller can generate, and the Keystore replaces the key under the same alias: a vault sealed in between would
     * become unreadable.
     */
    @Test
    fun concurrentFirstDeviceSecretCallsAgree() {
        TestDeviceSecret.delete()
        val noVault = File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "c7-none")
        val threads = 8
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(threads)
        try {
            val results = (1..threads).map { pool.submit<ByteArray> { start.await(); TestDeviceSecret.get(noVault) } }
            start.countDown()
            val secrets = results.map { it.get(60, TimeUnit.SECONDS) }
            val after = TestDeviceSecret.get(noVault)
            for (s in secrets) assertTrue("every caller must get the surviving key's secret", s.contentEquals(after))
        } finally {
            pool.shutdownNow()
            TestDeviceSecret.delete()
        }
    }

    /** Real Argon2id cost on this device with the default parameters (64 MiB, t=3). */
    @Test
    fun defaultKdfTiming() {
        val v = Vault.withStorage(MemStorage(), VaultConfig(null, 0uL))
        v.create(CreateConfig(KdfConfig(65536u, 3u, 1u), 0u), b("1"), prof("x"))
        val start = System.nanoTime()
        v.unlock(b("1"))
        val ms = (System.nanoTime() - start) / 1_000_000
        android.util.Log.i("DuressTiming", "default Argon2id unlock: $ms ms")
        assertTrue("unlock took $ms ms", ms < 30_000)
    }

    /**
     * Unlock cost for several Argon2id memory sizes (t=3, p=1), median of 3, logged under "DuressBench" as
     * `device|m_mib|median_ms|min_ms|max_ms`. Used to choose the default parameters for real phones.
     */
    @Test
    fun kdfBenchmark() {
        val device = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (Android ${android.os.Build.VERSION.RELEASE})"
        for (mib in listOf(16u, 32u, 64u, 128u)) {
            val v = Vault.withStorage(MemStorage(), VaultConfig(null, 0uL))
            v.create(CreateConfig(KdfConfig(mib * 1024u, 3u, 1u), 0u), b("1"), prof("x"))
            val runs = (1..3).map {
                val start = System.nanoTime()
                v.unlock(b("1"))
                (System.nanoTime() - start) / 1_000_000
            }.sorted()
            android.util.Log.i("DuressBench", "$device|$mib|${runs[1]}|${runs[0]}|${runs[2]}")
        }
    }

    /** The bytes stay in the app's storage; the lock file the app names holds no data and is never a symlink. */
    @Test
    fun storageWithLockFile() {
        val dir = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "lockfile-test")
        dir.deleteRecursively()
        dir.mkdirs()
        try {
            val lock = File(dir, "c7.lock")
            val storage = MemStorage()
            val v = Vault.withStorageAndLockFile(storage, lock.path, noDelay)
            v.create(fast, b("482915"), prof("real"))
            assertEquals(vaultFileLen().toInt(), storage.data!!.size)
            assertEquals(0L, lock.length())
            assertEquals("real", String(v.unlock(b("482915")).profile().secret))
            assertThrows<DuressException.InvalidPin> { v.unlock(b("999999")) }

            val linked = File(dir, "linked.lock")
            android.system.Os.symlink(File(dir, "elsewhere").path, linked.path)
            val viaLink = Vault.withStorageAndLockFile(storage, linked.path, noDelay)
            assertThrows<DuressException.Io> { viaLink.unlock(b("482915")) }
            assertTrue(!File(dir, "elsewhere").exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    /** A session whose view is stale writes nothing and takes the stored profile, so the next save can merge. */
    @Test
    fun conditionalSaveRefusesAStaleView() {
        val stale = vault.unlock(b("1379"))
        vault.unlock(b("1379")).setSettings(b("other"))
        assertFalse(stale.saveIfUnchanged(prof("lost")))
        assertEquals("decoy", secretOf("1379"))
        assertEquals("other", String(stale.profile().settings))
        assertTrue(stale.saveIfUnchanged(prof("merged")))
        assertEquals("merged", secretOf("1379"))

        val admin = vault.openAdmin(b("482915"))
        vault.unlock(b("482915")).setSettings(b("other"))
        assertFalse(admin.saveIfUnchanged(prof("lost")))
        assertEquals("real", secretOf("482915"))
        assertTrue(admin.saveIfUnchanged(prof("real-2")))
        assertEquals("real-2", secretOf("482915"))
    }

    /** Storage that `checkStorage` may call from two threads at once. */
    open class LockedStorage : VaultStorage {
        private var data: ByteArray? = null
        open fun transform(bytes: ByteArray): ByteArray = bytes.copyOf()
        @Synchronized override fun load(): ByteArray? = data
        override fun store(bytes: ByteArray) {
            val kept = transform(bytes)
            synchronized(this) { data = kept }
        }
        @Synchronized override fun delete() { data = null }
    }

    /** Keeps only what survives a round trip through UTF-8 text, as a text-only preference store would. */
    class TextStorage : LockedStorage() {
        override fun transform(bytes: ByteArray) = String(bytes, Charsets.UTF_8).toByteArray(Charsets.UTF_8)
    }

    @Test
    fun storageChecks() {
        val dir = File(InstrumentationRegistry.getInstrumentation().targetContext.cacheDir, "storage-check-test")
        dir.deleteRecursively()
        dir.mkdirs()
        try {
            val storage = LockedStorage()
            val checks = checkStorage(storage, storage, File(dir, "c7.lock").path, true)
            assertEquals(9, checks.size)
            for (c in checks) assertEquals("${c.name}: ${c.detail}", CheckOutcome.PASSED, c.outcome)
            val again = checkStorage(storage, null, null, false)
            assertEquals(listOf("starts_empty"), again.map { it.name })
            assertEquals(CheckOutcome.FAILED, again.single().outcome)

            val text = TextStorage()
            val outcomes = checkStorage(text, text, null, false).associate { it.name to it.outcome }
            assertEquals(CheckOutcome.FAILED, outcomes["binary_safe"])
            assertEquals(CheckOutcome.SKIPPED, outcomes["whole_files_while_writing"])
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun checkPinsFindsAPanicPinOneTypingErrorAway() {
        assertEquals(emptyList<PinProblem>(), checkPins(listOf(b("482915"), b("135791")), listOf(b("246802"))))
        assertEquals(
            listOf(PinProblem(PinRule.PANIC_TOO_CLOSE, blocking = true, panic = true, index = 0u)),
            checkPins(listOf(b("482915")), listOf(b("482916"))),
        )
    }

    @Test
    fun bip85() {
        assertEquals(1001u, coldcardDecoyIndex(24u, 1u))
    }
}
