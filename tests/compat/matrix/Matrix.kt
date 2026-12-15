import uniffi.duress_ffi.*

fun main(args: Array<String>) {
    val vault = Vault.withFile(args[1], VaultConfig(ByteArray(32) { 42 }, 0uL))
    val pin = "482915".encodeToByteArray()
    val expected = Profile(byteArrayOf(0, -128, -1), args[2].encodeToByteArray())
    if (args[0] == "write") {
        vault.create(CreateConfig(KdfConfig(64u, 1u, 1u)), pin, expected).wipe()
    } else {
        val profile = vault.unlock(pin).profile()
        check(profile.secret.contentEquals(expected.secret) && profile.settings.contentEquals(expected.settings))
    }
}
