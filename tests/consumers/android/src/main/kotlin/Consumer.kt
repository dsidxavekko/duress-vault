package io.duress.consumer

import android.app.Application
import uniffi.duress_ffi.vaultFileLen

class Consumer : Application() {
    override fun onCreate() {
        super.onCreate()
        check(vaultFileLen() == 16637uL)
    }
}
