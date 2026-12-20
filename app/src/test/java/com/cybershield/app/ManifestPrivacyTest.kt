package com.cybershield.app

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.io.File

/** Guards the app's privacy promises at the manifest level. */
class ManifestPrivacyTest {

    private val manifest = File("src/main/AndroidManifest.xml").readText()

    @Test fun noSmsOrBroadPackagePermissions() {
        listOf("READ_SMS", "RECEIVE_SMS", "QUERY_ALL_PACKAGES", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "MANAGE_EXTERNAL_STORAGE").forEach {
            assertThat(manifest).doesNotContain("android.permission.$it\"")
        }
    }

    @Test fun backupsAreDisabled() {
        assertThat(manifest).contains("""android:allowBackup="false"""")
    }

    @Test fun webShieldServiceCanOnlyBeBoundByAndroid() {
        val service = manifest.substringAfter("android:name=\".shield.WebShieldVpnService\"").substringBefore("</service>")
        assertThat(service).contains("""android:permission="android.permission.BIND_VPN_SERVICE"""")
    }
}
