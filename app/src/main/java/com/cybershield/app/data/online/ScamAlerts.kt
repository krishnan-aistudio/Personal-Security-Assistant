package com.cybershield.app.data.online

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.cybershield.app.BuildConfig
import com.cybershield.app.MainActivity
import com.cybershield.app.R
import com.cybershield.domain.online.OnlineResult
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.messaging.FirebaseMessaging
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.google.android.gms.tasks.Task
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.suspendCancellableCoroutine
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.coroutines.resume

/** Shows scam-alert notifications. */
@Singleton
class AlertNotifier @Inject constructor(@ApplicationContext private val context: Context) {

    fun canNotify(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun show(id: Long, title: String, body: String) {
        if (!canNotify()) return
        ensureChannel()
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_ALERTS, true)
        }
        val pending = PendingIntent.getActivity(context, id.toInt(), intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()
        try {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_BASE + id.toInt(), notification)
        } catch (error: SecurityException) {
            // Permission was revoked between the check and the call.
        }
    }

    private fun ensureChannel() {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Scam alerts", NotificationManager.IMPORTANCE_DEFAULT).apply {
                    description = "Warnings about scams spreading in your region"
                },
            )
        }
    }

    companion object {
        const val CHANNEL_ID = "scam_alerts"
        const val EXTRA_OPEN_ALERTS = "open_scam_alerts"
        private const val NOTIFICATION_BASE = 4000
    }
}

/**
 * Optional push delivery through Firebase Cloud Messaging. Firebase is initialised only when the
 * build includes a Firebase configuration and the user turns scam alerts on. Devices subscribe to a
 * region topic, so the server never holds device tokens.
 */
@Singleton
class PushManager @Inject constructor(@ApplicationContext private val context: Context) {

    val isConfigured: Boolean
        get() = listOf(BuildConfig.FIREBASE_APP_ID, BuildConfig.FIREBASE_API_KEY, BuildConfig.FIREBASE_PROJECT_ID, BuildConfig.FIREBASE_SENDER_ID)
            .all { it.isNotBlank() }

    private fun messaging(): FirebaseMessaging? {
        if (!isConfigured) return null
        return runCatching {
            if (FirebaseApp.getApps(context).isEmpty()) {
                val options = FirebaseOptions.Builder()
                    .setApplicationId(BuildConfig.FIREBASE_APP_ID)
                    .setApiKey(BuildConfig.FIREBASE_API_KEY)
                    .setProjectId(BuildConfig.FIREBASE_PROJECT_ID)
                    .setGcmSenderId(BuildConfig.FIREBASE_SENDER_ID)
                    .build()
                FirebaseApp.initializeApp(context, options)
            }
            FirebaseMessaging.getInstance()
        }.getOrNull()
    }

    suspend fun subscribe(region: String): Boolean {
        val fcm = messaging() ?: return false
        fcm.isAutoInitEnabled = true
        return fcm.subscribeToTopic(topic(region)).awaitSuccess() && fcm.subscribeToTopic(topic("GLOBAL")).awaitSuccess()
    }

    suspend fun unsubscribe(region: String) {
        val fcm = messaging() ?: return
        fcm.unsubscribeFromTopic(topic(region)).awaitSuccess()
        fcm.unsubscribeFromTopic(topic("GLOBAL")).awaitSuccess()
        fcm.isAutoInitEnabled = false
        fcm.deleteToken().awaitSuccess()
    }

    private fun topic(region: String) = "alerts-${region.lowercase()}"

    private suspend fun <T> Task<T>.awaitSuccess(): Boolean = suspendCancellableCoroutine { continuation ->
        addOnCompleteListener { continuation.resume(it.isSuccessful) }
    }
}

/** Schedules the background alert check that works with or without push. */
@Singleton
class AlertScheduler @Inject constructor(
    @ApplicationContext private val context: Context,
    private val push: PushManager,
    private val settings: OnlineSettingsRepository,
) {
    suspend fun enable() {
        val request = PeriodicWorkRequestBuilder<AlertSyncWorker>(12, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.KEEP, request)
        push.subscribe(settings.current().alertRegion)
    }

    suspend fun disable() {
        WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        push.unsubscribe(settings.current().alertRegion)
    }

    suspend fun changeRegion(oldRegion: String, newRegion: String) {
        if (push.isConfigured) {
            push.unsubscribe(oldRegion)
            push.subscribe(newRegion)
        }
        settings.setLastAlertId(0)
    }

    private companion object {
        const val WORK_NAME = "scam-alert-sync"
    }
}

@EntryPoint
@InstallIn(SingletonComponent::class)
interface AlertEntryPoint {
    fun online(): OnlineProtectionRepository
    fun settings(): OnlineSettingsRepository
    fun notifier(): AlertNotifier
}

/** Fetches new regional alerts and notifies the user. The first run only records where to start. */
class AlertSyncWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val entry = EntryPointAccessors.fromApplication(applicationContext, AlertEntryPoint::class.java)
        val last = entry.settings().current().lastAlertId
        return when (val result = entry.online().alerts(since = last)) {
            is OnlineResult.Success -> {
                val alerts = result.value
                val newest = alerts.maxOfOrNull { it.id } ?: return Result.success()
                if (last > 0) alerts.sortedByDescending { it.id }.take(3).forEach { entry.notifier().show(it.id, it.title, it.body) }
                entry.settings().setLastAlertId(newest)
                Result.success()
            }
            is OnlineResult.Failure -> Result.retry()
            else -> Result.success()
        }
    }
}

/** Receives pushed alerts. Topics only: the token is never sent to the CyberShield server. */
class AlertMessagingService : FirebaseMessagingService() {
    override fun onMessageReceived(message: RemoteMessage) {
        val title = message.notification?.title ?: message.data["title"] ?: return
        val body = message.notification?.body ?: message.data["body"].orEmpty()
        val id = message.data["alertId"]?.toLongOrNull() ?: System.currentTimeMillis() % 100_000
        EntryPointAccessors.fromApplication(applicationContext, AlertEntryPoint::class.java).notifier().show(id, title, body)
    }

    override fun onNewToken(token: String) = Unit
}
