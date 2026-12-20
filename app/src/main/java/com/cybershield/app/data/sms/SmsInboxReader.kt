package com.cybershield.app.data.sms

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Telephony
import androidx.core.content.ContextCompat
import com.cybershield.domain.engine.sms.SmsMessage
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Reads received SMS from Android's message store, only when the user opens the SMS inbox screen and has
 * granted READ_SMS. Messages are returned to the caller in memory and are never written anywhere: no
 * database, no history, no network. This is the only class in the app that touches the SMS provider.
 */
@Singleton
class SmsInboxReader @Inject constructor(@ApplicationContext private val context: Context) {

    fun hasPermission(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED

    /** The newest [limit] received messages, newest first. Empty if permission is missing. */
    suspend fun readInbox(limit: Int = DEFAULT_LIMIT): List<SmsMessage> = withContext(Dispatchers.IO) {
        if (!hasPermission()) return@withContext emptyList()
        val projection = arrayOf(
            Telephony.Sms._ID,
            Telephony.Sms.ADDRESS,
            Telephony.Sms.BODY,
            Telephony.Sms.DATE,
        )
        val messages = ArrayList<SmsMessage>(limit)
        context.contentResolver.query(
            Telephony.Sms.Inbox.CONTENT_URI,
            projection,
            null,
            null,
            "${Telephony.Sms.DATE} DESC",
        )?.use { cursor ->
            val id = cursor.getColumnIndexOrThrow(Telephony.Sms._ID)
            val address = cursor.getColumnIndexOrThrow(Telephony.Sms.ADDRESS)
            val body = cursor.getColumnIndexOrThrow(Telephony.Sms.BODY)
            val date = cursor.getColumnIndexOrThrow(Telephony.Sms.DATE)
            while (messages.size < limit && cursor.moveToNext()) {
                val text = cursor.getString(body).orEmpty()
                if (text.isBlank()) continue
                messages += SmsMessage(
                    id = cursor.getLong(id),
                    sender = cursor.getString(address).orEmpty().ifBlank { "Unknown" },
                    body = text,
                    timestampMillis = cursor.getLong(date),
                )
            }
        }
        messages
    }

    companion object {
        const val DEFAULT_LIMIT = 500
    }
}
