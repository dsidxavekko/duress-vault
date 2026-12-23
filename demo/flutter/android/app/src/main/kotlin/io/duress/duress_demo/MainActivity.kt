package io.duress.duress_demo

import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.KeyGenerator
import javax.crypto.Mac

class MainActivity : FlutterActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // No screenshots, and a blank card in recent apps: the task switcher must not keep a picture of the open
        // wallet (docs/INTEGRATION.md §3). This also blanks screenshots taken over adb, so a debuggable build started
        // with `--ez allow_screenshots true` leaves the flag off to retake the docs/demo screenshots
        // (docs/DEVELOPMENT.md). A release build ignores the extra.
        if (!(debuggable() && intent.getBooleanExtra("allow_screenshots", false))) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun debuggable() = (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "duress/device").setMethodCallHandler { call, result ->
            when (call.method) {
                // Two error codes: "missing" means that the key is gone, every other error may pass and must not cost the
                // user the vault. The argument is the vault file's path; without it no key may be generated.
                "deviceSecret" -> try {
                    val path = requireNotNull(call.arguments as? String) { "vault path expected" }
                    result.success(DeviceSecret.get(File(path)))
                } catch (e: DeviceKeyMissing) {
                    result.error("device_secret_missing", e.message, null)
                } catch (e: KeyPermanentlyInvalidatedException) {
                    result.error("device_secret_missing", e.message, null)
                } catch (e: Exception) {
                    result.error("device_secret", e.message, null)
                }
                "deleteDeviceSecret" -> try {
                    DeviceSecret.delete()
                    result.success(null)
                } catch (e: Exception) {
                    result.error("device_secret", e.message, null)
                }
                else -> result.notImplemented()
            }
        }
    }
}

class DeviceKeyMissing : Exception("a vault exists, but its device key was not found")

/**
 * 32-byte device secret for the vault (docs/INTEGRATION.md §1): HMAC-SHA256 over a fixed label with a
 * non-exportable Keystore key (StrongBox when the phone has one). A copied vault file is useless without it.
 */
object DeviceSecret {
    private const val ALIAS = "c7" // neutral: nothing about duress or profiles
    private val LABEL = "duress/v1/device-secret".toByteArray()

    /**
     * Generates a key only while [vaultFile] does not exist: generating under an alias that already exists replaces the
     * key, and every PIN of an existing vault would then return Corrupt. Only [DeviceKeyMissing] and
     * [KeyPermanentlyInvalidatedException] mean that the key is gone. Any other exception may pass: keep the file, and
     * let the user try again or restart the phone.
     *
     * Synchronized: two first calls at once (background threads, several Flutter isolates) could each generate, and a
     * vault created in between would be sealed to a key that no longer exists. The HMAC is taken from whatever key is
     * in the Keystore afterwards.
     */
    @Synchronized
    fun get(vaultFile: File): ByteArray {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        // Not containsAlias(): it also returns false when the Keystore call itself failed.
        if (ks.getKey(ALIAS, null) == null) {
            if (vaultFile.exists()) throw DeviceKeyMissing()
            generate()
        }
        val mac = Mac.getInstance("HmacSHA256").apply { init(ks.getKey(ALIAS, null)) }
        return mac.doFinal(LABEL)
    }

    /** Only after the last vault file is gone: no copy of it can be opened afterwards. */
    @Synchronized
    fun delete() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS)

    private fun generate() {
        // No setUserAuthenticationRequired: such a key dies with the screen lock and every profile with it.
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).apply {
            setKeySize(256)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true)
        }.build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore")
        try {
            gen.init(spec(strongBox = true))
            gen.generateKey()
        } catch (e: ProviderException) { // StrongBoxUnavailableException, or a StrongBox without HMAC-SHA256
            gen.init(spec(strongBox = false))
            gen.generateKey()
        }
    }
}
