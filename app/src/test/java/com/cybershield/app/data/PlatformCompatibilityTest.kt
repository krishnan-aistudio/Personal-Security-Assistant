package com.cybershield.app.data

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import com.cybershield.app.data.platform.AndroidInstalledAppsRepository
import com.cybershield.app.data.platform.DeviceSignalsProvider
import com.cybershield.domain.engine.permission.DefaultPermissionAnalyzer
import com.cybershield.domain.engine.permission.PermissionGroup
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.pm.ApplicationInfo
import android.content.pm.ResolveInfo

/** Runs platform code on several Android versions (minSdk 26 up to Android 16). */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 31, 33, 36])
class PlatformCompatibilityTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test fun deviceSignalsAreReadable() {
        val signals = DeviceSignalsProvider(context).read()
        assertThat(signals.androidSdk).isAtLeast(26)
    }

    @Test fun installedAppPermissionsAreReported() = runTest {
        val pm = shadowOf(context.packageManager)
        val pkg = "com.example.camera"
        val appInfo = ApplicationInfo().apply { packageName = pkg; name = "Example Camera"; targetSdkVersion = 34 }
        val info = PackageInfo().apply {
            packageName = pkg
            applicationInfo = appInfo
            requestedPermissions = arrayOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO")
            requestedPermissionsFlags = intArrayOf(PackageInfo.REQUESTED_PERMISSION_GRANTED, 0)
        }
        pm.installPackage(info)
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        pm.addResolveInfoForIntent(launcher, ResolveInfo().apply { activityInfo = ActivityInfo().apply { packageName = pkg; name = "Main"; applicationInfo = appInfo } })

        val repo = AndroidInstalledAppsRepository(context, DefaultPermissionAnalyzer(), Dispatchers.Unconfined)
        val report = repo.report(pkg)!!
        assertThat(report.has(PermissionGroup.CAMERA)).isTrue()
        assertThat(report.has(PermissionGroup.MICROPHONE)).isFalse()
        assertThat(repo.reports().map { it.app.packageName }).contains(pkg)
        assertThat(PackageManager.GET_PERMISSIONS).isNotEqualTo(0)
    }
}
