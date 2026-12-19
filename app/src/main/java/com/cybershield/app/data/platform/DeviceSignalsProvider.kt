package com.cybershield.app.data.platform

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import com.cybershield.domain.engine.checkup.DeviceSecuritySignals
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/** Reads device security facts using public APIs that need no permission. */
@Singleton
class DeviceSignalsProvider @Inject constructor(
    @ApplicationContext private val context: Context,
) {
    fun read(): DeviceSecuritySignals {
        val keyguard = context.getSystemService(KeyguardManager::class.java)
        val developerOptions = runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        }.getOrDefault(false)
        return DeviceSecuritySignals(
            screenLockEnabled = keyguard?.isDeviceSecure == true,
            developerOptionsEnabled = developerOptions,
            androidSdk = Build.VERSION.SDK_INT,
            securityPatch = Build.VERSION.SECURITY_PATCH.takeIf { it.isNotBlank() },
        )
    }
}
