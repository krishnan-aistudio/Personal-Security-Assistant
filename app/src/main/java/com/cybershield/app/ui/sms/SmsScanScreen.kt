package com.cybershield.app.ui.sms

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.text.input.ImeAction
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.theme.Spacing

@Composable
fun SmsScanScreen(
    onBack: () -> Unit,
    onResult: (String) -> Unit,
    viewModel: SmsScanViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    LaunchedEffect(viewModel) { viewModel.results.collect(onResult) }

    CsScreen(title = "Check an SMS", onBack = onBack) {
        item {
            Text(
                "Long-press the message in your SMS app, copy it, and paste it below. CyberShield never reads your inbox.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        item {
            CsTextField(
                value = state.message,
                onValueChange = viewModel::onMessageChange,
                label = "Message text",
                placeholder = "Dear customer, your KYC is pending…",
                singleLine = false,
                minLines = 5,
                maxLines = 12,
                imeAction = ImeAction.Default,
                errorMessage = state.error,
                supportingText = "${state.message.length} characters",
            )
        }
        item {
            CsPrimaryButton(
                text = if (state.scanning) "Analysing…" else "Check message",
                onClick = viewModel::scan,
                icon = Icons.Rounded.Search,
                loading = state.scanning,
            )
        }
        item {
            CsCard {
                Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                    Text("Scams CyberShield recognises", style = MaterialTheme.typography.titleSmall)
                    listOf(
                        "Fake bank alerts and KYC update threats",
                        "Requests for OTPs, PINs or card details",
                        "Fake payments, refunds and \"sent by mistake\" tricks",
                        "Lottery, prize and reward bait",
                        "Courier, electricity, police and tax impersonation",
                        "Fake jobs, investment schemes and screen-sharing requests",
                    ).forEach {
                        Text("• $it", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item {
            InfoBanner(
                "The message is analysed on your phone and is not saved. History keeps only the result.",
                icon = Icons.Rounded.VisibilityOff,
            )
        }
        item {
            InfoBanner(
                "Offline rules cannot catch every new scam. If a message pressures you to act, verify it through an official channel.",
                icon = Icons.Rounded.CloudOff,
            )
        }
    }
}
