package com.cybershield.app.apkshield

import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.cybershield.app.data.repository.IoDispatcher
import com.cybershield.domain.engine.apk.ApkFacts
import com.cybershield.domain.engine.apk.ApkSource
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

/** An APK file the user picked or shared, after inspection. */
data class ApkFileInspection(
    val uri: Uri,
    val facts: ApkFacts,
    /** True when the file's provider lets CyberShield delete it (quarantine). */
    val deletable: Boolean,
)

/**
 * Gathers [ApkFacts] through public PackageManager APIs, fully on the device.
 *
 * Installed apps: besides apps with a launcher icon, the manifest's <queries> make apps visible that
 * declare an accessibility service, a notification listener, an SMS receiver or a device admin
 * receiver. Those are exactly the capabilities scam apps abuse, including ones that hide their icon,
 * so CyberShield doesn't need the restricted QUERY_ALL_PACKAGES permission.
 */
@Singleton
class ApkInspector @Inject constructor(
    @ApplicationContext private val context: Context,
    @IoDispatcher private val io: CoroutineDispatcher,
) {
    private val pm: PackageManager get() = context.packageManager

    suspend fun inspectFile(uri: Uri): ApkFileInspection = withContext(io) {
        val resolver = context.contentResolver
        val name = displayName(resolver, uri)
        val dir = File(context.cacheDir, "apk-check").apply { mkdirs() }
        val copy = File(dir, "${UUID.randomUUID()}.apk")
        try {
            var tooBig = false
            resolver.openInputStream(uri)?.use { input ->
                copy.outputStream().use { output ->
                    val buffer = ByteArray(64 * 1024)
                    var total = 0L
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        total += read
                        if (total > MAX_APK_BYTES) {
                            tooBig = true
                            break
                        }
                        output.write(buffer, 0, read)
                    }
                }
            } ?: throw IllegalStateException("The file couldn't be opened.")
            if (tooBig) throw IllegalStateException("The file is too large to check.")

            val info = archiveInfo(copy)
            val facts = if (info == null) {
                ApkFacts(source = ApkSource.FILE, fileName = name, unreadable = true)
            } else {
                info.applicationInfo?.apply {
                    sourceDir = copy.absolutePath
                    publicSourceDir = copy.absolutePath
                }
                ApkFacts(
                    source = ApkSource.FILE,
                    fileName = name,
                    appLabel = info.applicationInfo?.loadLabel(pm)?.toString(),
                    packageName = info.packageName,
                    requestedPermissions = info.requestedPermissions?.toSet().orEmpty(),
                    hasAccessibilityService = info.services.orEmpty().any { it.permission == BIND_ACCESSIBILITY },
                    hasNotificationListener = info.services.orEmpty().any { it.permission == BIND_NOTIFICATION_LISTENER },
                    hasDeviceAdmin = info.receivers.orEmpty().any { it.permission == BIND_DEVICE_ADMIN },
                    targetSdk = info.applicationInfo?.targetSdkVersion ?: 0,
                )
            }
            ApkFileInspection(uri, facts, deletable = canDelete(resolver, uri))
        } finally {
            copy.delete()
        }
    }

    /** Deletes the picked file through its provider. Returns true on success. */
    suspend fun deleteFile(uri: Uri): Boolean = withContext(io) {
        runCatching { DocumentsContract.deleteDocument(context.contentResolver, uri) }.getOrDefault(false)
    }

    /** Facts for every visible, non-system app other than CyberShield itself. */
    suspend fun installedApps(): List<ApkFacts> = withContext(io) {
        val launcher = activities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)).packages()
        val accessibility = services(Intent(ACCESSIBILITY_ACTION)).filter { it.serviceInfo?.permission == BIND_ACCESSIBILITY }.packages()
        val listeners = services(Intent(NOTIFICATION_LISTENER_ACTION)).filter { it.serviceInfo?.permission == BIND_NOTIFICATION_LISTENER }.packages()
        val admins = receivers(Intent(DEVICE_ADMIN_ACTION)).filter { it.activityInfo?.permission == BIND_DEVICE_ADMIN }.packages()
        val smsReceivers = receivers(Intent(SMS_RECEIVED_ACTION)).packages()

        (launcher + accessibility + listeners + admins + smsReceivers - context.packageName).mapNotNull { pkg ->
            val info = packageInfo(pkg) ?: return@mapNotNull null
            val app = info.applicationInfo
            val isSystem = app != null && (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem) return@mapNotNull null
            ApkFacts(
                source = ApkSource.INSTALLED,
                appLabel = app?.loadLabel(pm)?.toString() ?: pkg,
                packageName = pkg,
                requestedPermissions = info.requestedPermissions?.toSet().orEmpty(),
                hasAccessibilityService = pkg in accessibility,
                hasNotificationListener = pkg in listeners,
                hasDeviceAdmin = pkg in admins,
                hasLauncherIcon = pkg in launcher,
                installerPackage = installerOf(pkg),
                isSystemApp = false,
                targetSdk = app?.targetSdkVersion ?: 0,
            )
        }
    }

    private fun installerOf(pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(pkg).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(pkg)
        }
    }.getOrNull()

    private fun archiveInfo(file: File): PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(file.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(file.absolutePath, flags)
            }
        }.getOrNull()
    }

    private fun packageInfo(pkg: String): PackageInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
        }
    }.getOrNull()

    private fun activities(intent: Intent): List<ResolveInfo> = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(intent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(intent, 0)
        }
    }.getOrDefault(emptyList())

    private fun services(intent: Intent): List<ResolveInfo> = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentServices(intent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentServices(intent, 0)
        }
    }.getOrDefault(emptyList())

    private fun receivers(intent: Intent): List<ResolveInfo> = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryBroadcastReceivers(intent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryBroadcastReceivers(intent, 0)
        }
    }.getOrDefault(emptyList())

    private fun List<ResolveInfo>.packages(): Set<String> =
        mapNotNull { it.activityInfo?.packageName ?: it.serviceInfo?.packageName }.toSet()

    private fun displayName(resolver: ContentResolver, uri: Uri): String? = runCatching {
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }.getOrNull() ?: uri.lastPathSegment?.substringAfterLast('/')

    private fun canDelete(resolver: ContentResolver, uri: Uri): Boolean = runCatching {
        if (!DocumentsContract.isDocumentUri(context, uri)) return@runCatching false
        resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), null, null, null)?.use { cursor ->
            cursor.moveToFirst() && (cursor.getInt(0) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE) != 0
        } ?: false
    }.getOrDefault(false)

    companion object {
        const val APK_MIME = "application/vnd.android.package-archive"
        private const val MAX_APK_BYTES = 300L * 1024 * 1024
        private const val BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
        private const val BIND_NOTIFICATION_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
        private const val BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
        private const val ACCESSIBILITY_ACTION = "android.accessibilityservice.AccessibilityService"
        private const val NOTIFICATION_LISTENER_ACTION = "android.service.notification.NotificationListenerService"
        private const val DEVICE_ADMIN_ACTION = "android.app.action.DEVICE_ADMIN_ENABLED"
        private const val SMS_RECEIVED_ACTION = "android.provider.Telephony.SMS_RECEIVED"
    }
}

/** Holds an APK shared or opened from another app until the APK shield screen picks it up. Memory only. */
@Singleton
class PendingApkHolder @Inject constructor() {
    private val _pending = MutableStateFlow<Uri?>(null)
    val pending: StateFlow<Uri?> = _pending.asStateFlow()

    fun put(uri: Uri) {
        _pending.value = uri
    }

    /** Returns and clears the pending file, if it is still [uri]. */
    fun consume(uri: Uri): Boolean = _pending.compareAndSet(uri, null)
}
