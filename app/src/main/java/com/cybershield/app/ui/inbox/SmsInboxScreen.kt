package com.cybershield.app.ui.inbox

import android.Manifest
import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountBalance
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Dangerous
import androidx.compose.material.icons.rounded.Inbox
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.LocalOffer
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.IconBadge
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.openAppSettings
import com.cybershield.domain.engine.sms.CategorizedSms
import com.cybershield.domain.engine.sms.SmsCategory

/** Reads the phone's SMS inbox (with permission) and sorts it into scam, OTP, bank, promotions and more. */
@Composable
fun SmsInboxScreen(
    onBack: () -> Unit,
    onOpenResult: (String) -> Unit,
    viewModel: SmsInboxViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission(), viewModel::onPermissionResult)
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { viewModel.onResume() }

    CsScreen(
        title = "SMS inbox",
        onBack = onBack,
        actions = {
            if (state.hasPermission) {
                IconButton(onClick = viewModel::refresh) { Icon(Icons.Rounded.Refresh, contentDescription = "Read messages again") }
            }
        },
    ) {
        if (!state.hasPermission) {
            item {
                CsHeroCard {
                    Text("Sort your SMS and spot scams", style = MaterialTheme.typography.titleLarge, color = CsTheme.colors.onHero)
                    Text(
                        "CyberShield can read the messages on this phone and sort them into scams, OTPs, bank alerts, " +
                            "promotions, updates and personal messages. Everything is checked on your phone. " +
                            "Messages are never uploaded or saved.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = CsTheme.colors.onHero.copy(alpha = 0.8f),
                    )
                    Spacer(Modifier.size(Spacing.lg))
                    CsPrimaryButton(
                        "Allow access to SMS",
                        onClick = { permissionLauncher.launch(Manifest.permission.READ_SMS) },
                        icon = Icons.Rounded.Sms,
                    )
                }
            }
            if (state.permissionDenied) {
                item {
                    InfoBanner(
                        "SMS access was not allowed. If Android no longer asks, turn on SMS for CyberShield in app settings.",
                        icon = Icons.Rounded.Warning,
                        tint = CsTheme.colors.riskMedium,
                    )
                }
                item {
                    CsSecondaryButton("Open app settings", onClick = { context.openAppSettings(context.packageName) }, icon = Icons.Rounded.Settings)
                }
            }
            item { PrivacyNote() }
            return@CsScreen
        }

        when {
            state.loading && state.messages.isEmpty() -> item { LoadingState("Reading and checking your messages…") }
            state.error -> item {
                ErrorState("Couldn't read your messages", "Android didn't return the SMS inbox. Please try again.", onRetry = viewModel::refresh)
            }
            state.messages.isEmpty() -> item {
                EmptyState(icon = Icons.Rounded.Inbox, title = "No messages", message = "There are no received SMS on this phone.")
            }
            else -> {
                item { Summary(state) }
                item {
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                        FilterChip(
                            selected = state.filter == null,
                            onClick = { viewModel.setFilter(null) },
                            label = { Text("All ${state.messages.size}") },
                        )
                        SmsCategory.entries.filter { (state.counts[it] ?: 0) > 0 }.forEach { category ->
                            FilterChip(
                                selected = state.filter == category,
                                onClick = { viewModel.setFilter(category) },
                                label = { Text("${category.label} ${state.counts[category]}") },
                                leadingIcon = { Icon(category.icon, contentDescription = null, tint = category.tint()) },
                            )
                        }
                    }
                }
                state.filter?.let { filter ->
                    item {
                        Text(filter.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                items(state.visible, key = { it.message.id }) { item ->
                    MessageCard(item, onClick = { onOpenResult(viewModel.openDetails(item)) })
                }
                item { PrivacyNote() }
            }
        }
    }
}

@Composable
private fun Summary(state: SmsInboxUiState) {
    val scams = state.counts[SmsCategory.SCAM] ?: 0
    val suspicious = state.counts[SmsCategory.SUSPICIOUS] ?: 0
    val (text, tint) = when {
        scams > 0 -> "$scams likely scam${if (scams == 1) "" else "s"} found in your last ${state.messages.size} messages. Don't open their links or reply." to CsTheme.colors.riskVeryHigh
        suspicious > 0 -> "No clear scams, but $suspicious message${if (suspicious == 1) " needs" else "s need"} a careful look." to CsTheme.colors.riskMedium
        else -> "No scam signs found in your last ${state.messages.size} messages." to CsTheme.colors.riskLow
    }
    InfoBanner(text, icon = if (scams > 0) Icons.Rounded.Dangerous else Icons.Rounded.Sms, tint = tint)
}

@Composable
private fun MessageCard(item: CategorizedSms, onClick: () -> Unit) {
    val category = item.category
    CsCard(onClick = onClick, contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.Top) {
            IconBadge(category.icon, tint = category.tint())
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        item.message.sender,
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        DateUtils.getRelativeTimeSpanString(item.message.timestampMillis).toString(),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    item.message.body,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.size(Spacing.xs))
                val reason = item.scan.assessment.findings.firstOrNull { it.points > 0 }?.title
                Text(
                    if (category <= SmsCategory.SUSPICIOUS && reason != null) "${category.label} · $reason" else category.label,
                    style = MaterialTheme.typography.labelMedium,
                    color = category.tint(),
                )
            }
        }
    }
}

@Composable
private fun PrivacyNote() {
    InfoBanner(
        "Messages are checked on your phone with CyberShield's offline scam rules. They are not uploaded, not saved " +
            "and not added to your scan history. Tap a message to see why it was flagged.",
        icon = Icons.Rounded.CloudOff,
    )
}

private val SmsCategory.icon: ImageVector
    get() = when (this) {
        SmsCategory.SCAM -> Icons.Rounded.Dangerous
        SmsCategory.SUSPICIOUS -> Icons.Rounded.Warning
        SmsCategory.OTP -> Icons.Rounded.Key
        SmsCategory.TRANSACTION -> Icons.Rounded.AccountBalance
        SmsCategory.UPDATES -> Icons.Rounded.Notifications
        SmsCategory.PROMOTION -> Icons.Rounded.LocalOffer
        SmsCategory.PERSONAL -> Icons.Rounded.Person
    }

@Composable
private fun SmsCategory.tint(): Color = when (this) {
    SmsCategory.SCAM -> CsTheme.colors.riskVeryHigh
    SmsCategory.SUSPICIOUS -> CsTheme.colors.riskMedium
    SmsCategory.OTP -> MaterialTheme.colorScheme.tertiary
    SmsCategory.TRANSACTION -> MaterialTheme.colorScheme.primary
    SmsCategory.UPDATES -> MaterialTheme.colorScheme.secondary
    SmsCategory.PROMOTION -> MaterialTheme.colorScheme.onSurfaceVariant
    SmsCategory.PERSONAL -> CsTheme.colors.riskLow
}
