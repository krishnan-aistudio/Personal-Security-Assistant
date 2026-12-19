package com.cybershield.app

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.io.File

/** Guards the app's privacy promises at the manifest level. */
class ManifestPrivacyTest {

    private val manifest = File("src/main/AndroidManifest.xml").readText()

    @Test fun internetPermissionIsRemoved() {
        assertThat(manifest).contains("""android:name="android.permission.INTERNET" tools:node="remove"""")
    }

    @Test fun noSmsOrBroadPackagePermissions() {
        listOf("READ_SMS", "RECEIVE_SMS", "QUERY_ALL_PACKAGES", "READ_CONTACTS", "ACCESS_FINE_LOCATION").forEach {
            assertThat(manifest).doesNotContain("android.permission.$it")
        }
    }

    @Test fun backupsAreDisabled() {
        assertThat(manifest).contains("""android:allowBackup="false"""")
    }
}
