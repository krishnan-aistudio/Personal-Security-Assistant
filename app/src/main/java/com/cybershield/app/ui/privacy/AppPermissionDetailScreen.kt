package com.cybershield.app.ui.privacy

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.data.online.Availability
import com.cybershield.app.ui.online.FeatureGateCard
import com.cybershield.app.ui.online.StatusRow
import com.cybershield.app.ui.online.ToolState
import com.cybershield.app.ui.online.problemMessage
import com.cybershield.domain.online.AppReputation
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.IconBadge
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.openAppSettings
import com.cybershield.domain.engine.permission.PermissionGrant
import java.text.DateFormat
import java.util.Date

@Composable
fun AppPermissionDetailScreen(
    packageName: String,
    onBack: () -> Unit,
    onOpenPremium: () -> Unit,
    viewModel: AppPermissionDetailViewModel = hiltViewModel(),
) {
    val reputationAvailability by viewModel.reputationAvailability.collectAsStateWithLifecycle()
    val reputation by viewModel.reputation.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val state by viewModel.state.collectAsStateWithLifecycle()
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { viewModel.load(packageName) }

    CsScreen(title = "App permissions", onBack = onBack) {
        when (val s = state) {
            AppDetailUiState.Loading -> item { LoadingState("Reading permissions…") }
            AppDetailUiState.NotFound -> item {
                ErrorState("App not found", "It may have been uninstalled.", onRetry = onBack, retryLabel = "Go back")
            }
            is AppDetailUiState.Loaded -> {
                val report = s.report
                val app = report.app
                item {
                    CsCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            AppIcon(app.packageName, size = 56.dp)
                            Spacer(Modifier.width(Spacing.md))
                            Column(Modifier.weight(1f)) {
                                Text(app.appName, style = MaterialTheme.typography.titleLarge)
                                Text(app.packageName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                val meta = listOfNotNull(
                                    app.versionName?.let { "Version $it" },
                                    app.lastUpdateTime.takeIf { it > 0 }?.let { "Updated ${DateFormat.getDateInstance().format(Date(it))}" },
                                    if (app.isSystemApp) "System app" else null,
                                ).joinToString(" • ")
                                if (meta.isNotEmpty()) Text(meta, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        Spacer(Modifier.size(Spacing.md))
                        Text(report.priority.label, style = MaterialTheme.typography.titleSmall, color = report.priority.color())
                    }
                }
                item {
                    CsPrimaryButton(
                        "Manage permissions in Android Settings",
                        icon = Icons.Rounded.Settings,
                        onClick = { context.openAppSettings(app.packageName) },
                    )
                }
                if (reputationAvailability != null && reputationAvailability != Availability.NO_SERVER) {
                    item {
                        AppReputationCard(
                            availability = reputationAvailability,
                            state = reputation,
                            onCheck = { viewModel.checkReputation(app.packageName) },
                            onEnable = viewModel::enableReputation,
                            onOpenPremium = onOpenPremium,
                        )
                    }
                }
                if (report.observations.isNotEmpty()) {
                    item {
                        CsCard {
                            Text("Worth knowing", style = MaterialTheme.typography.titleMedium)
                            report.observations.forEach {
                                Spacer(Modifier.size(Spacing.xs))
                                Text("• $it", style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
                val granted = report.grants.filter { it.granted }
                val notGranted = report.grants.filter { !it.granted }
                item { SectionHeader("Allowed (${granted.size})") }
                if (granted.isEmpty()) {
                    item { InfoBanner("This app has no sensitive permissions allowed.", icon = Icons.Rounded.Info) }
                } else {
                    items(granted, key = { "g-" + it.group.name }) { GrantRow(it) }
                }
                if (notGranted.isNotEmpty()) {
                    item { SectionHeader("Requested but not allowed (${notGranted.size})") }
                    items(notGranted, key = { "n-" + it.group.name }) { GrantRow(it) }
                }
                item {
                    InfoBanner(
                        "Apps often need permissions for legitimate features, like a camera app using the camera. Remove access only if a permission doesn't match what you use the app for. Some special access (such as drawing over other apps) can only be verified in Android Settings.",
                        icon = Icons.Rounded.Visibility,
                    )
                }
            }
        }
    }
}

@Composable
private fun AppReputationCard(
    availability: Availability?,
    state: ToolState<AppReputation>,
    onCheck: () -> Unit,
    onEnable: () -> Unit,
    onOpenPremium: () -> Unit,
) {
    if (availability != Availability.ACTIVE) {
        FeatureGateCard(OnlineFeature.APP_REPUTATION, availability, onEnable, onOpenPremium)
        return
    }
    CsCard {
        Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            Text("Malware check", style = MaterialTheme.typography.titleSmall)
            when (val result = state.result) {
                is OnlineResult.Success -> {
                    val rep = result.value
                    StatusRow(
                        when (rep.verdict) {
                            AppReputation.Verdict.DANGEROUS -> CheckStatus.DANGER
                            AppReputation.Verdict.SUSPICIOUS -> CheckStatus.WARNING
                            AppReputation.Verdict.NO_DETECTIONS -> CheckStatus.CLEAN
                            AppReputation.Verdict.UNKNOWN -> CheckStatus.UNAVAILABLE
                        },
                        rep.verdict.label,
                        rep.explanation,
                    )
                }
                null -> Text(
                    "Look this exact version up in the VirusTotal database of 70+ antivirus engines. Only a fingerprint of the app is sent.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                else -> result.problemMessage()?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error) }
            }
            CsSecondaryButton(if (state.result == null) "Check with VirusTotal" else "Check again", onClick = onCheck, icon = Icons.Rounded.Security, enabled = !state.loading)
        }
    }
}

@Composable
private fun GrantRow(grant: PermissionGrant) {
    CsCard(contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.Top) {
            IconBadge(
                grant.group.icon,
                tint = if (grant.granted) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                size = 40.dp,
            )
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(grant.group.title, style = MaterialTheme.typography.titleSmall)
                Text(grant.group.whyItMatters, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                grant.note?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                Spacer(Modifier.size(2.dp))
                Text(
                    grant.permissions.joinToString(", ") { it.substringAfterLast('.') },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (!grant.granted) {
                Icon(Icons.Rounded.Info, contentDescription = "Not allowed", tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
            }
        }
    }
}
