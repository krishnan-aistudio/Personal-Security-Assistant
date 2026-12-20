package com.cybershield.app.ui.home

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.ReportProblem
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.WorkspacePremium
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import android.provider.Settings
import com.cybershield.app.ui.util.openSystemSettings
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.AdaptiveGrid
import com.cybershield.app.ui.components.CenteredLazyColumn
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.IconBadge
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.ScoreGauge
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.components.ShieldLogo
import com.cybershield.app.ui.history.ScanRecordRow
import com.cybershield.app.ui.theme.CsColors
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.engine.checkup.CheckStatus
import com.cybershield.domain.engine.checkup.SecurityCheckup

private data class QuickAction(val title: String, val subtitle: String, val icon: ImageVector, val onClick: () -> Unit)

@Composable
fun HomeScreen(
    onScanLink: () -> Unit,
    onCheckSms: () -> Unit,
    onScanQr: () -> Unit,
    onCheckPermissions: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenHistoryItem: (Long) -> Unit,
    onOpenTips: () -> Unit,
    onOpenArticle: (String) -> Unit,
    onOpenPremium: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenLearn: () -> Unit,
    onOpenOnlineTools: () -> Unit,
    viewModel: HomeViewModel = hiltViewModel(),
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { viewModel.refreshDeviceSignals() }

    val actions = listOf(
        QuickAction("Scan a Link", "Check before you tap", Icons.Rounded.Link, onScanLink),
        QuickAction("Check an SMS", "Spot fake messages", Icons.Rounded.Sms, onCheckSms),
        QuickAction("Scan QR Code", "See where it leads", Icons.Rounded.QrCodeScanner, onScanQr),
        QuickAction("App Permissions", "Who can access what", Icons.Rounded.AdminPanelSettings, onCheckPermissions),
    )

    Scaffold(containerColor = MaterialTheme.colorScheme.background) { padding ->
        CenteredLazyColumn(contentPadding = padding) {
            item {
                Row(Modifier.fillMaxWidth().padding(vertical = Spacing.sm), verticalAlignment = Alignment.CenterVertically) {
                    ShieldLogo(size = 36.dp)
                    Spacer(Modifier.width(Spacing.sm))
                    Column(Modifier.weight(1f)) {
                        Text("CyberShield", style = MaterialTheme.typography.titleLarge)
                        Text(
                            "Your Personal Security Assistant",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    IconButton(onClick = onOpenSettings) { Icon(Icons.Rounded.Settings, contentDescription = "Settings") }
                }
            }

            item {
                val checkup = state.checkup
                if (state.loading || checkup == null) LoadingState("Running your security checkup…")
                else CheckupCard(checkup, scans = state.scansLast30Days, onCheckPermissions = onCheckPermissions, onOpenLearn = onOpenLearn)
            }

            item { SectionHeader("Quick scan") }
            item {
                AdaptiveGrid(actions, minItemWidth = 150.dp) { action ->
                    CsCard(onClick = action.onClick) {
                        IconBadge(action.icon)
                        Spacer(Modifier.height(Spacing.md))
                        Text(action.title, style = MaterialTheme.typography.titleSmall)
                        Text(
                            action.subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            item {
                CsListItem(
                    "Online tools",
                    subtitle = "Breach checks, scam numbers, Wi-Fi safety and scam alerts",
                    icon = Icons.Rounded.Public,
                    onClick = onOpenOnlineTools,
                )
            }

            item { SectionHeader("Recent activity", actionLabel = "See all", onAction = onOpenHistory) }
            if (state.recentScans.isEmpty() && !state.loading) {
                item {
                    CsCard {
                        EmptyState(
                            icon = Icons.Rounded.History,
                            title = "No scans yet",
                            message = "Links, messages and QR codes you check will appear here as redacted summaries.",
                        )
                    }
                }
            } else {
                items(state.recentScans, key = { it.id }) { record ->
                    ScanRecordRow(record, onClick = { onOpenHistoryItem(record.id) })
                }
            }

            state.tip?.let { tip ->
                item { SectionHeader("Security tip of the day", actionLabel = "All tips", onAction = onOpenTips) }
                item {
                    CsListItem(
                        title = tip.title,
                        subtitle = tip.body,
                        icon = Icons.Rounded.Lightbulb,
                        iconTint = CsTheme.colors.riskMedium,
                        onClick = { tip.articleId?.let(onOpenArticle) ?: onOpenTips() },
                    )
                }
            }

            item {
                CsListItem(
                    title = if (state.isPremium) "CyberShield Premium is active" else "Upgrade to CyberShield Premium",
                    subtitle = if (state.isPremium) "Thank you for supporting private, offline security."
                    else "1-year history, export and rule tuning. Core protection stays free.",
                    icon = Icons.Rounded.WorkspacePremium,
                    iconTint = CsColors.Teal500,
                    onClick = onOpenPremium,
                )
            }
            item { Spacer(Modifier.height(Spacing.lg)) }
        }
    }
}

@Composable
private fun CheckupCard(checkup: SecurityCheckup, scans: Int, onCheckPermissions: () -> Unit, onOpenLearn: () -> Unit) {
    val colors = CsTheme.colors
    val context = LocalContext.current
    val gaugeColor = when {
        checkup.score >= 80 -> CsColors.Teal400
        checkup.score >= 50 -> CsColors.RiskMediumDark
        else -> CsColors.RiskHighDark
    }
    CsHeroCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ScoreGauge(
                score = checkup.score,
                color = gaugeColor,
                size = 112.dp,
                strokeWidth = 10.dp,
                caption = "CHECKUP",
                trackColor = Color.White.copy(alpha = 0.12f),
                textColor = colors.onHero,
            )
            Spacer(Modifier.width(Spacing.lg))
            Column(verticalArrangement = Arrangement.spacedBy(Spacing.xs)) {
                Text("Security checkup", style = MaterialTheme.typography.titleLarge, color = colors.onHero)
                Text(
                    "${checkup.passed} of ${checkup.items.size} checks passed • $scans scans this month",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.onHero.copy(alpha = 0.8f),
                )
            }
        }
        Spacer(Modifier.height(Spacing.lg))
        Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            checkup.items.forEach { item ->
                val (icon, tint) = when (item.status) {
                    CheckStatus.PASSED -> Icons.Rounded.CheckCircle to CsColors.Teal400
                    CheckStatus.ATTENTION -> Icons.Rounded.ReportProblem to CsColors.RiskMediumDark
                    CheckStatus.UNKNOWN -> Icons.AutoMirrored.Rounded.HelpOutline to CsColors.Slate400
                }
                val action: (() -> Unit)? = when {
                    item.status != CheckStatus.ATTENTION -> null
                    item.id == "permission_review" -> onCheckPermissions
                    item.id == "awareness" -> onOpenLearn
                    item.id == "screen_lock" -> { { context.openSystemSettings(Settings.ACTION_SECURITY_SETTINGS) } }
                    item.id == "developer_options" -> { { context.openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) } }
                    item.id == "security_patch" -> { { context.openSystemSettings(Settings.ACTION_DEVICE_INFO_SETTINGS) } }
                    else -> null
                }
                Row(verticalAlignment = Alignment.Top) {
                    Icon(icon, contentDescription = item.status.name, tint = tint, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(Spacing.sm))
                    Column(Modifier.weight(1f)) {
                        Text(item.title, style = MaterialTheme.typography.titleSmall, color = colors.onHero)
                        Text(item.detail, style = MaterialTheme.typography.bodySmall, color = colors.onHero.copy(alpha = 0.75f))
                    }
                    if (action != null) {
                        androidx.compose.material3.TextButton(onClick = action) {
                            Text("Fix", color = CsColors.Teal400)
                        }
                    }
                }
            }
        }
        Spacer(Modifier.height(Spacing.md))
        Text(
            SecurityCheckup.DISCLAIMER,
            style = MaterialTheme.typography.labelSmall,
            color = colors.onHero.copy(alpha = 0.65f),
        )
    }
}
