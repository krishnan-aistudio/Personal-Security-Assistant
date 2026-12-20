package com.cybershield.app

import com.google.common.truth.Truth.assertWithMessage
import org.junit.Test
import java.io.File

/**
 * READ_SMS is used by one feature only, the SMS inbox sorter. This keeps every use of the SMS provider in
 * [com.cybershield.app.data.sms.SmsInboxReader], and keeps that reader free of storage and history code,
 * so message text can't quietly be saved or sent anywhere.
 */
class SmsAccessConfinementTest {

    private val reader = "src/main/java/com/cybershield/app/data/sms/SmsInboxReader.kt"

    @Test fun onlyTheInboxReaderTouchesTheSmsProvider() {
        val offenders = File("src/main/java").walkTopDown()
            .filter { it.extension == "kt" && !it.invariantSeparatorsPath.endsWith(reader) }
            .filter { file -> file.readText().let { "Telephony.Sms" in it || "content://sms" in it } }
            .map { it.name }
            .toList()
        assertWithMessage("SMS provider access outside SmsInboxReader").that(offenders).isEmpty()
    }

    @Test fun inboxCodeNeverPersistsMessages() {
        val code = listOf(File(reader), File("src/main/java/com/cybershield/app/ui/inbox"))
            .flatMap { it.walkTopDown().filter { f -> f.extension == "kt" }.toList() }
            .joinToString("\n") { it.readText() }
        listOf("ScanHistoryRepository", "ScanSmsUseCase", "Room", "DataStore", "SharedPreferences", "openFileOutput").forEach {
            assertWithMessage("Inbox code must not use $it").that(code.contains(it)).isFalse()
        }
    }
}
