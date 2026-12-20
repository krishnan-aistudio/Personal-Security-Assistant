package com.cybershield.app.ui.online

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Dangerous
import androidx.compose.material.icons.rounded.HelpOutline
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.WorkspacePremium
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.cybershield.app.data.online.Availability
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult

/**
 * Shown in place of an online tool until the user turns the feature on. The "Turn on" button
 * first shows exactly what will be sent and where, so consent is informed.
 */
@Composable
fun FeatureGateCard(
    feature: OnlineFeature,
    availability: Availability?,
    onEnable: () -> Unit,
    onOpenPremium: () -> Unit,
) {
    when (availability) {
        null, Availability.ACTIVE -> Unit
        Availability.NO_SERVER -> InfoBanner(
            "${feature.title} needs the CyberShield server, which is not set up in this version of the app.",
            icon = Icons.Rounded.CloudOff,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Availability.NEEDS_PREMIUM -> CsCard {
            Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                Text("${feature.title} is part of Premium", style = MaterialTheme.typography.titleSmall)
                Text(feature.description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                CsPrimaryButton("See Premium", onClick = onOpenPremium, icon = Icons.Rounded.WorkspacePremium)
            }
        }
        Availability.OFF -> {
            var confirm by remember { mutableStateOf(false) }
            CsCard {
                Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                    Text("Turn on ${feature.title.lowercase()}?", style = MaterialTheme.typography.titleSmall)
                    Text(feature.description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    CsPrimaryButton("Turn on", onClick = { confirm = true }, icon = Icons.Rounded.Public)
                }
            }
            if (confirm) {
                ConsentDialog(feature, onConfirm = { confirm = false; onEnable() }, onDismiss = { confirm = false })
            }
        }
    }
}

@Composable
fun ConsentDialog(feature: OnlineFeature, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Turn on ${feature.title.lowercase()}?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                Text(feature.description)
                Text("What is sent", style = MaterialTheme.typography.titleSmall)
                Text(feature.whatIsSent, style = MaterialTheme.typography.bodyMedium)
                Text("Sent to", style = MaterialTheme.typography.titleSmall)
                Text(feature.sentTo, style = MaterialTheme.typography.bodyMedium)
                Text("You can turn this off at any time in Settings > Online protection.", style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = { TextButton(onClick = onConfirm) { Text("Turn on") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
fun statusColor(status: CheckStatus): Color = when (status) {
    CheckStatus.CLEAN -> CsTheme.colors.riskLow
    CheckStatus.WARNING -> CsTheme.colors.riskMedium
    CheckStatus.DANGER -> CsTheme.colors.riskVeryHigh
    CheckStatus.UNAVAILABLE -> MaterialTheme.colorScheme.onSurfaceVariant
}

fun statusIcon(status: CheckStatus) = when (status) {
    CheckStatus.CLEAN -> Icons.Rounded.CheckCircle
    CheckStatus.WARNING -> Icons.Rounded.Warning
    CheckStatus.DANGER -> Icons.Rounded.Dangerous
    CheckStatus.UNAVAILABLE -> Icons.Rounded.HelpOutline
}

@Composable
fun StatusRow(status: CheckStatus, title: String, detail: String?) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(statusIcon(status), contentDescription = status.name.lowercase(), tint = statusColor(status), modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(Spacing.sm))
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            if (!detail.isNullOrBlank()) {
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** Plain-language message for results that did not succeed. */
fun OnlineResult<*>.problemMessage(): String? = when (this) {
    is OnlineResult.Success -> null
    OnlineResult.Disabled -> "This feature is turned off."
    OnlineResult.NotConfigured -> "This feature is not set up on the CyberShield server yet."
    OnlineResult.RateLimited -> "You have reached today's limit for this check. Try again tomorrow."
    is OnlineResult.Failure -> message
}
