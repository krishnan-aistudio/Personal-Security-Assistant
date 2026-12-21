package com.cybershield.app.data

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.domain.engine.firewall.AppFirewall
import com.cybershield.domain.engine.firewall.TunnelPlan
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** The app firewall's settings and how they decide what the VPN does. */
class FirewallPreferencesTest {

    @get:Rule val folder = TemporaryFolder()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val prefs by lazy {
        UserPreferencesRepository(PreferenceDataStoreFactory.create(scope = scope) { folder.newFile("p.preferences_pb").also { it.delete() } })
    }
    private val own = "com.cybershield.app"

    @After fun tearDown() = scope.cancel()

    private suspend fun plan() = prefs.current().let {
        AppFirewall.plan(it.webShieldWanted, it.firewallEnabled, it.firewallBlockedApps, own)
    }

    @Test fun `firewall is off by default`() = runTest {
        val current = prefs.current()
        assertThat(current.firewallEnabled).isFalse()
        assertThat(current.firewallBlockedApps).isEmpty()
        assertThat(plan()).isEqualTo(TunnelPlan.Off)
    }

    @Test fun `blocking an app turns the firewall on`() = runTest {
        prefs.setFirewallBlocked("com.game", true)
        assertThat(prefs.current().firewallEnabled).isTrue()
        assertThat(plan()).isEqualTo(TunnelPlan.Firewall(setOf("com.game"), webShieldPaused = false))
    }

    @Test fun `unblocking the last app hands the vpn back to the web shield`() = runTest {
        prefs.setWebShieldWanted(true)
        prefs.setFirewallBlocked("com.game", true)
        assertThat(plan()).isEqualTo(TunnelPlan.Firewall(setOf("com.game"), webShieldPaused = true))
        prefs.setFirewallBlocked("com.game", false)
        assertThat(plan()).isEqualTo(TunnelPlan.WebShield)
    }

    @Test fun `pausing the firewall keeps the list`() = runTest {
        prefs.setFirewallBlocked("com.game", true)
        prefs.setFirewallEnabled(false)
        assertThat(prefs.current().firewallBlockedApps).containsExactly("com.game")
        assertThat(plan()).isEqualTo(TunnelPlan.Off)
    }

    @Test fun `switching the vpn off in android settings turns both features off`() = runTest {
        prefs.setWebShieldWanted(true)
        prefs.setFirewallBlocked("com.game", true)
        prefs.turnOffVpnFeatures()
        assertThat(plan()).isEqualTo(TunnelPlan.Off)
        assertThat(prefs.current().firewallBlockedApps).containsExactly("com.game")
    }
}
