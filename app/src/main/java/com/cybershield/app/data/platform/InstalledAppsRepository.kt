package com.cybershield.app.data.platform

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import com.cybershield.app.data.repository.IoDispatcher
import com.cybershield.domain.engine.permission.AppPermissionReport
import com.cybershield.domain.engine.permission.InstalledAppInfo
import com.cybershield.domain.engine.permission.PermissionAnalyzer
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Reads installed apps and their granted permissions through public PackageManager APIs.
 *
 * Package visibility: the manifest declares a <queries> element for launcher activities, so on
 * Android 11+ CyberShield only sees apps the user can open from the home screen. It deliberately does
 * not request QUERY_ALL_PACKAGES.
 */
interface InstalledAppsRepository {
    suspend fun reports(): List<AppPermissionReport>
    suspend fun report(packageName: String): AppPermissionReport?
    suspend fun icon(packageName: String): Drawable?
}

@Singleton
class AndroidInstalledAppsRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val analyzer: PermissionAnalyzer,
    @IoDispatcher private val io: CoroutineDispatcher,
) : InstalledAppsRepository {

    private val pm: PackageManager get() = context.packageManager

    override suspend fun reports(): List<AppPermissionReport> = withContext(io) {
        launcherPackages()
            .mapNotNull { packageInfo(it) }
            .map { analyzer.analyze(it.toAppInfo()) }
            .sortedWith(compareByDescending<AppPermissionReport> { it.priority.ordinal }.thenBy { it.app.appName.lowercase() })
    }

    override suspend fun report(packageName: String): AppPermissionReport? = withContext(io) {
        packageInfo(packageName)?.let { analyzer.analyze(it.toAppInfo()) }
    }

    override suspend fun icon(packageName: String): Drawable? = withContext(io) {
        runCatching { pm.getApplicationIcon(packageName) }.getOrNull()
    }

    private fun launcherPackages(): Set<String> {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val activities = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, 0)
        }
        return activities.map { it.activityInfo.packageName }.toSet() - context.packageName
    }

    private fun packageInfo(packageName: String): PackageInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
        }
    }.getOrNull()

    private fun PackageInfo.toAppInfo(): InstalledAppInfo {
        val requested = requestedPermissions?.toList().orEmpty()
        val flags = requestedPermissionsFlags
        val granted = requested.filterIndexed { index, _ ->
            flags != null && index < flags.size && (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }
        val appInfo = applicationInfo
        return InstalledAppInfo(
            packageName = packageName,
            appName = appInfo?.loadLabel(pm)?.toString() ?: packageName,
            isSystemApp = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            requestedPermissions = requested.toSet(),
            grantedPermissions = granted.toSet(),
            versionName = versionName,
            firstInstallTime = firstInstallTime,
            lastUpdateTime = lastUpdateTime,
            targetSdk = appInfo?.targetSdkVersion ?: 0,
        )
    }
}
