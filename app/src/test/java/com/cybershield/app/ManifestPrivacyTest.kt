package com.cybershield.app

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.io.File

/** Guards the app's privacy promises at the manifest level. */
class ManifestPrivacyTest {

    private val manifest = File("src/main/AndroidManifest.xml").readText()
    private val networkConfig = File("src/main/res/xml/network_security_config.xml").readText()

    @Test fun networkIsHttpsOnly() {
        assertThat(manifest).contains("""android:networkSecurityConfig="@xml/network_security_config"""")
        assertThat(networkConfig).contains("""cleartextTrafficPermitted="false"""")
        assertThat(networkConfig).doesNotContain("""cleartextTrafficPermitted="true"""")
    }

    @Test fun noSmsOrBroadPackagePermissions() {
        listOf("READ_SMS", "RECEIVE_SMS", "QUERY_ALL_PACKAGES", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "READ_PHONE_STATE", "READ_CALL_LOG", "MANAGE_EXTERNAL_STORAGE").forEach {
            assertThat(manifest).doesNotContain("android.permission.$it\"")
        }
    }

    @Test fun advertisingIdAndLibraryTelemetryAreRemoved() {
        assertThat(manifest).contains("""android:name="com.google.android.gms.permission.AD_ID" tools:node="remove"""")
        assertThat(manifest).contains("TransportBackendDiscovery")
        assertThat(manifest).contains("""android:name="firebase_messaging_auto_init_enabled" android:value="false"""")
        assertThat(manifest).contains("""android:name="firebase_analytics_collection_deactivated" android:value="true"""")
    }

    @Test fun backupsAreDisabled() {
        assertThat(manifest).contains("""android:allowBackup="false"""")
    }

    @Test fun webShieldServiceCanOnlyBeBoundByAndroid() {
        val service = manifest.substringAfter("android:name=\".shield.WebShieldVpnService\"").substringBefore("</service>")
        assertThat(service).contains("""android:permission="android.permission.BIND_VPN_SERVICE"""")
    }
}
