package com.cybershield.app.ui.firewall

import android.app.Activity
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.shield.ShieldMode
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.privacy.AppIcon
import com.cybershield.app.ui.theme.CsColors
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing

/** App firewall: switch internet access off for chosen apps, using CyberShield's local VPN. */
@Composable
fun AppFirewallScreen(
    onBack: () -> Unit,
    viewModel: AppFirewallViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val status = state.status
    val context = LocalContext.current

    // What to do once Android's VPN consent dialog is accepted: turn the firewall on, or block one app.
    var pending by rememberSaveable { mutableStateOf<String?>(null) }
    val runPending = { action: String ->
        if (action == MASTER) viewModel.setEnabled(true) else viewModel.setBlocked(action, true)
    }
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val action = pending
        pending = null
        if (result.resultCode == Activity.RESULT_OK && action != null) runPending(action)
    }
    val withConsent = { action: String ->
        val prepare = VpnService.prepare(context)
        if (prepare == null) {
            runPending(action)
        } else {
            pending = action
            consent.launch(prepare)
        }
    }

    val active = status.running && status.mode == ShieldMode.FIREWALL

    CsScreen(title = "App firewall", onBack = onBack) {
        item {
            CsHeroCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Block, contentDescription = null, tint = if (active) CsColors.Teal400 else CsTheme.colors.onHero.copy(alpha = 0.6f))
                    Spacer(Modifier.width(Spacing.sm))
                    Text(
                        when {
                            active -> "Firewall is on"
                            state.enabled && state.blockedCount == 0 -> "Pick apps to block"
                            else -> "Firewall is off"
                        },
                        style = MaterialTheme.typography.titleLarge,
                        color = CsTheme.colors.onHero,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(
                        checked = state.enabled,
                        onCheckedChange = { on -> if (on) withConsent(MASTER) else viewModel.setEnabled(false) },
                        modifier = Modifier.semantics { contentDescription = "App firewall" },
                    )
                }
                Text(
                    "Turn off internet for any app. Blocked apps can't use Wi-Fi or mobile data, while every other app works as usual. " +
                        "It runs only on your phone, and nothing is sent anywhere.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CsTheme.colors.onHero.copy(alpha = 0.8f),
                )
                if (active) {
                    Spacer(Modifier.size(Spacing.lg))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        Stat("${status.firewallApps}", if (status.firewallApps == 1) "app blocked" else "apps blocked")
                        Stat("${status.firewallDropped}", "connections stopped")
                    }
                }
            }
        }
        status.error?.let { item { InfoBanner(it, icon = Icons.Rounded.Warning, tint = CsTheme.colors.riskHigh) } }
        if (state.enabled && state.webShieldWanted && state.blockedCount > 0) {
            item {
                InfoBanner(
                    "Android lets CyberShield run only one VPN at a time, so the web shield is paused while the firewall blocks apps. " +
                        "It comes back by itself when you turn the firewall off or unblock every app.",
                    icon = Icons.Rounded.Info,
                    tint = CsTheme.colors.riskMedium,
                )
            }
        }

        item {
            CsTextField(
                value = state.query,
                onValueChange = viewModel::onQueryChange,
                label = "Search apps",
                leadingIcon = Icons.Rounded.Search,
            )
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Include system apps", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                Switch(checked = state.showSystemApps, onCheckedChange = viewModel::setShowSystemApps)
            }
        }

        when {
            state.loading -> item { LoadingState("Loading your apps…") }
            state.error -> item {
                ErrorState("Couldn't read installed apps", "Android didn't return the app list. Please try again.", onRetry = viewModel::refresh)
            }
            state.visible.isEmpty() -> item {
                EmptyState(icon = Icons.Rounded.Apps, title = "No matching apps", message = "Try a different search, or include system apps.")
            }
            else -> {
                item { SectionHeader("Internet access") }
                items(state.visible, key = { it.packageName }) { app ->
                    AppRow(
                        app = app,
                        firewallOn = state.enabled,
                        onAllowedChange = { allowed -> if (allowed) viewModel.setBlocked(app.packageName, false) else withConsent(app.packageName) },
                    )
                }
            }
        }

        item {
            InfoBanner(
                "How it works: CyberShield starts a local VPN that only the blocked apps use, and drops everything they send. " +
                    "Apps already open may take a moment to notice. Don't turn on \"Block connections without VPN\" in Android's VPN settings " +
                    "while the firewall is on, as that would cut off every app.",
                icon = Icons.Rounded.Info,
            )
        }
        item {
            InfoBanner(
                "Only apps you can open from your home screen are listed. CyberShield itself can't be blocked.",
                icon = Icons.Rounded.CloudOff,
            )
        }
    }
}

private const val MASTER = "__firewall__"

@Composable
private fun Stat(value: String, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = MaterialTheme.typography.headlineSmall, color = CsTheme.colors.onHero)
        Text(label, style = MaterialTheme.typography.labelSmall, color = CsTheme.colors.onHero.copy(alpha = 0.7f))
    }
}

@Composable
private fun AppRow(app: FirewallApp, firewallOn: Boolean, onAllowedChange: (Boolean) -> Unit) {
    CsCard(contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AppIcon(app.packageName)
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f)) {
                Text(app.name, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    when {
                        app.blocked && firewallOn -> "No internet"
                        app.blocked -> "Will be blocked when the firewall is on"
                        !app.usesInternet -> "Doesn't use the internet"
                        else -> "Internet allowed"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (app.blocked && firewallOn) CsTheme.colors.riskHigh else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(Spacing.sm))
            Switch(
                checked = !app.blocked,
                onCheckedChange = onAllowedChange,
                modifier = Modifier.semantics { contentDescription = "Internet for ${app.name}" },
            )
        }
    }
}
