package com.cybershield.app.shield

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.cybershield.app.MainActivity
import com.cybershield.app.R
import com.cybershield.app.data.prefs.UserPreferencesRepository
import dagger.hilt.android.AndroidEntryPoint
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Asks the user, with a notification, whether to block a tracker or ad domain the first time an app
 * uses it. The notification has Block and Allow buttons; the same choice is offered in the Web shield screen.
 */
@Singleton
class TrackerPromptNotifier @Inject constructor(@ApplicationContext private val context: Context) {
    @Volatile private var lastAlertAt = 0L

    fun canNotify(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

    fun ask(tracker: PendingTracker) {
        if (!canNotify()) return
        ensureChannel()
        val now = System.currentTimeMillis()
        // Sound or vibrate at most once a minute, however many new trackers a page loads.
        val quiet = now - lastAlertAt < QUIET_MS
        if (!quiet) lastAlertAt = now

        val app = tracker.apps.firstOrNull()
        val text = if (app != null) "$app is contacting ${tracker.lastDomain}" else "An app is contacting ${tracker.lastDomain}"
        val open = PendingIntent.getActivity(
            context, 0,
            Intent(context, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                .putExtra(EXTRA_OPEN_WEB_SHIELD, true),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("Block tracker ${tracker.matchedRule}?")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$text. It's a known tracker or ad service. It was let through for now."))
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setCategory(NotificationCompat.CATEGORY_RECOMMENDATION)
            .setSilent(quiet)
            .setGroup(GROUP)
            .setAutoCancel(true)
            .setContentIntent(open)
            .addAction(0, "Block", decision(tracker.matchedRule, block = true))
            .addAction(0, "Allow", decision(tracker.matchedRule, block = false))
            .build()
        try {
            NotificationManagerCompat.from(context).notify(idFor(tracker.matchedRule), notification)
        } catch (_: SecurityException) {
            // Permission was revoked between the check and the call.
        }
    }

    fun dismiss(matchedRule: String) = NotificationManagerCompat.from(context).cancel(idFor(matchedRule))

    private fun decision(rule: String, block: Boolean): PendingIntent = PendingIntent.getBroadcast(
        context,
        idFor(rule) * 2 + if (block) 1 else 0,
        Intent(context, TrackerDecisionReceiver::class.java)
            .setAction(if (block) ACTION_BLOCK else ACTION_ALLOW)
            .putExtra(EXTRA_RULE, rule),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun idFor(rule: String) = NOTIFICATION_BASE + (rule.hashCode() and 0xFFFFF)

    private fun ensureChannel() {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Tracker questions", NotificationManager.IMPORTANCE_DEFAULT).apply {
                    description = "Asks whether to block a tracker or ad service the first time an app uses it"
                },
            )
        }
    }

    companion object {
        const val EXTRA_OPEN_WEB_SHIELD = "open_web_shield"
        const val ACTION_BLOCK = "com.cybershield.app.shield.BLOCK_TRACKER"
        const val ACTION_ALLOW = "com.cybershield.app.shield.ALLOW_TRACKER"
        const val EXTRA_RULE = "rule"
        private const val CHANNEL_ID = "tracker_prompts"
        private const val GROUP = "tracker_prompts"
        private const val NOTIFICATION_BASE = 0x100000
        private const val QUIET_MS = 60_000L
    }
}

/** Handles the Block and Allow buttons on a tracker notification. Not exported: only CyberShield's own intents reach it. */
@AndroidEntryPoint
class TrackerDecisionReceiver : BroadcastReceiver() {
    @Inject lateinit var preferences: UserPreferencesRepository
    @Inject lateinit var monitor: WebShieldMonitor
    @Inject lateinit var notifier: TrackerPromptNotifier

    override fun onReceive(context: Context, intent: Intent) {
        val rule = intent.getStringExtra(TrackerPromptNotifier.EXTRA_RULE) ?: return
        val block = when (intent.action) {
            TrackerPromptNotifier.ACTION_BLOCK -> true
            TrackerPromptNotifier.ACTION_ALLOW -> false
            else -> return
        }
        val pending = goAsync()
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                if (block) preferences.setWebShieldBlocked(rule, true) else preferences.setWebShieldAllowed(rule, true)
                monitor.decided(rule)
                notifier.dismiss(rule)
            } finally {
                pending.finish()
            }
        }
    }
}
