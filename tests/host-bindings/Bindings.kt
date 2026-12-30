// Kotlin side of tests/host-bindings/run.sh: what only the generated Kotlin code can get wrong. Runs on the host's JVM.
import uniffi.duress_ffi.*

private class Storage : VaultStorage {
    var data: ByteArray? = null
    var escape: (() -> Throwable)? = null

    override fun load(): ByteArray? = data

    override fun store(bytes: ByteArray) {
        escape?.let { throw it() }
        data = bytes
    }

    override fun delete() {
        escape?.let { throw it() }
        data = null
    }
}

private fun pin(s: String) = s.toByteArray()

private fun profile(s: String) = Profile(s.toByteArray(), "{}".toByteArray())

private val config get() = VaultConfig(minUnlockMs = 0u, allowWithoutDeviceSecret = true)

private val fast = CreateConfig(KdfConfig(64u, 1u, 1u))

private inline fun <reified E : Throwable> fails(what: String, call: () -> Unit) {
    try {
        call()
    } catch (e: Throwable) {
        check(e is E) { "$what: expected ${E::class.simpleName}, got $e" }
        return
    }
    error("$what: expected ${E::class.simpleName}, but it succeeded")
}

/** The generated code catches `Exception`. An `Error` escapes it and is reported to nobody: not a stored vault. */
private fun errorsThatEscape() {
    val errors = listOf({ OutOfMemoryError("test") }, { NotImplementedError("test") }, { AssertionError("test") })
    for (error in errors) {
        val name = error()::class.simpleName!!
        val storage = Storage()
        val vault = Vault.withStorage(storage, config)
        storage.escape = error
        fails<DuressException.Io>("create, $name in store") { vault.create(fast, pin("482915"), profile("real")) }
        storage.escape = null
        val admin = vault.create(fast, pin("482915"), profile("real"))
        admin.addPanic(pin("0000"), admin.addDecoy(pin("1379"), profile("decoy")), listOf())
        storage.escape = error
        fails<DuressException.Io>("panic PIN, $name in store") { vault.unlock(pin("0000")) }
        storage.escape = null
        check(String(vault.unlock(pin("482915")).profile().secret) == "real")
        storage.escape = error
        fails<DuressException.Io>("delete, $name in delete") { vault.delete() }
        storage.escape = null
        vault.delete()
        check(!vault.isInitialized())
    }
}

private fun textForms() {
    val profile = profile("abandon ability")
    val config = VaultConfig(deviceSecret = ByteArray(32) { 7 }, minUnlockMs = 0u)
    check("$profile" == "Profile(secret: 15 bytes, settings: 2 bytes)") { "$profile" }
    check("device_secret: 32 bytes" in "$config" && "7, 7" !in "$config") { "$config" }
    check("97, 98" !in "${listOf(profile)}")
}

private fun wipedVault() {
    val vault = Vault.withStorage(Storage(), config)
    vault.create(fast, pin("482915"), profile("real"))
    val session = vault.unlock(pin("482915"))
    vault.wipe()
    fails<DuressException.Wiped>("unlock after wipe") { vault.unlock(pin("482915")) }
    check(String(session.profile().secret) == "real")
}

fun main() {
    errorsThatEscape()
    textForms()
    wipedVault()
    println("Kotlin bindings: ok")
}
