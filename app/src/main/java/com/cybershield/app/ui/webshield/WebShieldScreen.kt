package com.cybershield.app.ui.webshield

import android.Manifest
import android.app.Activity
import android.os.Build
import android.net.VpnService
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.shield.BlockedQuery
import com.cybershield.app.shield.LookupEvent
import com.cybershield.app.shield.LookupOutcome
import com.cybershield.app.shield.PendingTracker
import com.cybershield.app.shield.ShieldMode
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.theme.CsColors
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.openSystemSettings
import com.cybershield.domain.engine.dns.BlockCategory

/** Web shield: the on-device DNS firewall that blocks scam and tracker domains for every app. */
@Composable
fun WebShieldScreen(
    onBack: () -> Unit,
    viewModel: WebShieldViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val status = state.status
    val context = LocalContext.current
    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) viewModel.turnOn()
    }
    // Tracker questions arrive as notifications, so ask for that permission when the shield is turned on.
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    val turnOn = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && viewModel.wantsNotifications()) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val prepare = VpnService.prepare(context)
        if (prepare == null) viewModel.turnOn() else consent.launch(prepare)
    }
    val active = status.running && status.mode == ShieldMode.WEB_SHIELD
    val paused = state.wanted && status.mode == ShieldMode.FIREWALL
    var newDomain by rememberSaveable { mutableStateOf("") }
    var domainError by rememberSaveable { mutableStateOf<String?>(null) }
    var showAllLookups by rememberSaveable { mutableStateOf(false) }

    CsScreen(title = "Web shield", onBack = onBack) {
        item {
            CsHeroCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Shield, contentDescription = null, tint = if (active) CsColors.Teal400 else CsTheme.colors.onHero.copy(alpha = 0.6f))
                    Spacer(Modifier.width(Spacing.sm))
                    Text(
                        when {
                            active -> "Web shield is on"
                            paused -> "Web shield is paused"
                            else -> "Web shield is off"
                        },
                        style = MaterialTheme.typography.titleLarge,
                        color = CsTheme.colors.onHero,
                        modifier = Modifier.weight(1f),
                    )
                    Switch(checked = state.wanted && status.running, onCheckedChange = { on -> if (on) turnOn() else viewModel.turnOff() })
                }
                Text(
                    "Blocks scam, phishing and tracker websites in every app, using a local VPN that runs only on your phone. " +
                        "Your traffic is never sent to a CyberShield server.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CsTheme.colors.onHero.copy(alpha = 0.8f),
                )
                if (active) {
                    Spacer(Modifier.size(Spacing.lg))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                        Stat("${status.blocked}", "blocked")
                        Stat("${status.queries}", "lookups")
                    }
                }
            }
        }
        if (paused) {
            item {
                InfoBanner(
                    "The app firewall is on, and Android lets CyberShield run only one VPN at a time, so the web shield is paused. " +
                        "It comes back by itself when you turn the app firewall off.",
                    icon = Icons.Rounded.Info,
                    tint = CsTheme.colors.riskMedium,
                )
            }
        }
        status.error?.let { item { InfoBanner(it, icon = Icons.Rounded.Warning, tint = CsTheme.colors.riskHigh) } }
        if (active && status.privateDnsBypass) {
            item {
                InfoBanner(
                    "Private DNS is set to a specific provider, so apps skip the shield. Set Private DNS to \"Automatic\" in Settings > Network.",
                    icon = Icons.Rounded.Warning,
                    tint = CsTheme.colors.riskMedium,
                )
            }
        }

        item { SectionHeader("What to block") }
        item {
            ToggleRow(
                "Scam and phishing sites",
                "${state.scamRules} known dangerous domains, checked on your phone.",
                state.blockScams,
                viewModel::setBlockScams,
            )
        }
        item {
            ToggleRow(
                "Trackers and ads",
                "${state.trackerRules} advertising and tracking services, including their subdomains.",
                state.blockTrackers,
                viewModel::setBlockTrackers,
            )
        }
        if (state.blockTrackers) {
            item {
                ToggleRow(
                    "Ask before blocking trackers",
                    if (state.askTrackers) {
                        "New trackers are let through and you're asked, with a notification, whether to block them. Scam sites are always blocked at once."
                    } else {
                        "Trackers and ads are blocked straight away. You can still allow any of them below."
                    },
                    state.askTrackers,
                    viewModel::setAskTrackers,
                )
            }
        }

        if (active && status.pendingTrackers.isNotEmpty()) {
            item { SectionHeader("Block these trackers?") }
            item {
                Text(
                    "These were let through while you decide. Your choice covers the whole domain and is remembered.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            items(status.pendingTrackers.take(30), key = { "pending-" + it.matchedRule }) { pending ->
                PendingRow(
                    pending,
                    onBlock = { viewModel.decide(pending.matchedRule, block = true) },
                    onAllow = { viewModel.decide(pending.matchedRule, block = false) },
                )
            }
        }

        if (active) {
            item { SectionHeader("Live lookups") }
            if (status.recentLookups.isEmpty()) {
                item { Hint("Lookups appear here as apps connect to websites.") }
            } else {
                val shown = if (showAllLookups) status.recentLookups else status.recentLookups.take(LIVE_PREVIEW)
                items(shown) { LookupRow(it) }
                if (status.recentLookups.size > LIVE_PREVIEW) {
                    item {
                        TextButton(onClick = { showAllLookups = !showAllLookups }) {
                            Text(if (showAllLookups) "Show fewer" else "Show the last ${status.recentLookups.size} lookups")
                        }
                    }
                }
            }

            if (status.blockedByApp.isNotEmpty()) {
                item { SectionHeader("Blocked by app") }
                item {
                    CsCard(contentPadding = Spacing.md) {
                        status.blockedByApp.entries.sortedByDescending { it.value }.forEach { (app, count) ->
                            Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text(app, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("$count blocked", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }

            item { SectionHeader("Blocked sites") }
            if (status.recentBlocked.isEmpty()) {
                item { Hint("Nothing blocked yet. Blocked sites appear here while the shield is on, and are forgotten when it stops.") }
            } else {
                item {
                    Hint(
                        "${status.blocked} blocked lookups from ${status.recentBlocked.size} ${if (status.recentBlocked.size == 1) "site" else "sites"}. " +
                            "Apps often ask for the same site many times, so each site is listed once with how often it was blocked.",
                    )
                }
                items(status.recentBlocked, key = { "recent-" + it.domain }) { blocked ->
                    val allowedNow = blocked.matchedRule in state.allowed
                    BlockedRow(
                        blocked,
                        allowedNow = allowedNow,
                        onToggle = { if (allowedNow) viewModel.blockAgain(blocked.matchedRule) else viewModel.allow(blocked.matchedRule) },
                    )
                }
            }
        }

        item { SectionHeader("Your block list") }
        item {
            CsTextField(
                value = newDomain,
                onValueChange = { newDomain = it; domainError = null },
                label = "Block a website",
                placeholder = "example.com",
                leadingIcon = Icons.Rounded.Add,
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Done,
                onImeAction = {
                    if (viewModel.block(newDomain)) newDomain = "" else domainError = "Enter a domain like example.com"
                },
                errorMessage = domainError,
            )
        }
        items(state.blocked, key = { "blocked-$it" }) { domain ->
            DomainRow(
                domain, "Blocked by you",
                actionLabel = "Allow", onAction = { viewModel.allow(domain) },
                onRemove = { viewModel.removeBlocked(domain) },
            )
        }
        if (state.allowed.isNotEmpty()) {
            item { SectionHeader("Always allowed") }
            items(state.allowed, key = { "allowed-$it" }) { domain ->
                DomainRow(
                    domain, "Never blocked",
                    actionLabel = "Block", onAction = { viewModel.blockAgain(domain) },
                    onRemove = { viewModel.removeAllowed(domain) },
                )
            }
        }

        item { SectionHeader("Keep it on") }
        item {
            CsSecondaryButton(
                "Turn on Always-on VPN",
                onClick = { context.openSystemSettings(Settings.ACTION_VPN_SETTINGS) },
                icon = Icons.Rounded.VpnKey,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        item {
            InfoBanner(
                "In VPN settings, tap the gear next to CyberShield and turn on Always-on VPN, so the shield restarts after a reboot " +
                    "and Android warns you if any app tries to switch it off.",
                icon = Icons.Rounded.Lock,
            )
        }
        item {
            InfoBanner(
                "How it works: only DNS lookups (the step where an app asks for a website's address) pass through the shield. " +
                    "Allowed lookups go to your network's usual DNS server; blocked ones get \"no such site\". " +
                    "Android allows one VPN at a time, so the shield can't run alongside another VPN app.",
                icon = Icons.Rounded.Info,
            )
        }
        item {
            InfoBanner(
                "Nothing about the sites you visit is saved or uploaded. The recent and pending lists, including which app used each site, live in memory and clear when the shield stops. Only your block and allow choices are saved.",
                icon = Icons.Rounded.CloudOff,
            )
        }
    }
}

@Composable
private fun Stat(value: String, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, style = MaterialTheme.typography.headlineSmall, color = CsTheme.colors.onHero)
        Text(label, style = MaterialTheme.typography.labelSmall, color = CsTheme.colors.onHero.copy(alpha = 0.7f))
    }
}

@Composable
private fun ToggleRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    CsCard(contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.width(Spacing.sm))
            Switch(checked = checked, onCheckedChange = onChange)
        }
    }
}

@Composable
private fun BlockedRow(blocked: BlockedQuery, allowedNow: Boolean, onToggle: () -> Unit) {
    CsCard(contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(blocked.domain, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    if (allowedNow) "Allowed by you" else blocked.category.label,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (blocked.category == BlockCategory.SCAM && !allowedNow) CsTheme.colors.riskVeryHigh else MaterialTheme.colorScheme.onSurfaceVariant,
                )
                AppLine(listOfNotNull(blocked.app))
            }
            if (blocked.count > 1) {
                Text("×${blocked.count}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton(onClick = onToggle) { Text(if (allowedNow) "Block again" else "Allow") }
        }
    }
}

@Composable
private fun PendingRow(pending: PendingTracker, onBlock: () -> Unit, onAllow: () -> Unit) {
    CsCard(contentPadding = Spacing.md) {
        Text(pending.matchedRule, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text(
            "Tracker or ad · let through ${pending.hits} ${if (pending.hits == 1) "time" else "times"}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        AppLine(pending.apps)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
            TextButton(onClick = onAllow) { Text("Allow") }
            TextButton(onClick = onBlock) { Text("Block") }
        }
    }
}

@Composable
private fun Hint(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** One line of the live feed: the site, the app that asked, and what the shield did. */
@Composable
private fun LookupRow(event: LookupEvent) {
    val (label, color) = when (event.outcome) {
        LookupOutcome.BLOCKED -> "Blocked" to CsTheme.colors.riskHigh
        LookupOutcome.ASKED -> "Let through, asking" to CsTheme.colors.riskMedium
        LookupOutcome.ALLOWED -> "Allowed" to CsTheme.colors.riskLow
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(event.domain, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                event.app ?: "App unknown",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(Modifier.width(Spacing.sm))
        Text(label, style = MaterialTheme.typography.labelSmall, color = color)
    }
}

/** "Used by Chrome, YouTube", or a note when Android didn't say which app it was. */
@Composable
private fun AppLine(apps: List<String>) {
    Text(
        if (apps.isEmpty()) "App unknown" else "Used by ${apps.take(3).joinToString()}" + if (apps.size > 3) " and ${apps.size - 3} more" else "",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.primary,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
    )
}

@Composable
private fun DomainRow(domain: String, subtitle: String, actionLabel: String, onAction: () -> Unit, onRemove: () -> Unit) {
    CsCard(contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(domain, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            TextButton(onClick = onAction) { Text(actionLabel) }
            IconButton(onClick = onRemove) { Icon(Icons.Rounded.Close, contentDescription = "Forget $domain") }
        }
    }
}

private const val LIVE_PREVIEW = 15
