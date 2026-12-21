package com.cybershield.app.ui.sms

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.cybershield.app.data.online.Availability
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.online.FeatureGateCard
import com.cybershield.app.ui.online.StatusRow
import com.cybershield.app.ui.online.problemMessage
import com.cybershield.domain.online.AiVerdict
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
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
    onOpenPremium: () -> Unit,
    viewModel: SmsScanViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val aiAvailability by viewModel.aiAvailability.collectAsStateWithLifecycle()
    var showAiSetup by remember { mutableStateOf(false) }
    LaunchedEffect(viewModel) { viewModel.results.collect(onResult) }

    CsScreen(title = "Check an SMS", onBack = onBack) {
        item {
            Text(
                "Long-press the message in your SMS app, copy it, and paste it below. To check your whole inbox at once, use Sort my SMS inbox.",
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
        if (aiAvailability != null && aiAvailability != Availability.NO_SERVER) {
            item {
                CsSecondaryButton(
                    text = if (state.aiRunning) "Asking AI…" else "Deep check with AI",
                    onClick = { if (aiAvailability == Availability.ACTIVE) viewModel.analyzeWithAi() else showAiSetup = true },
                    icon = Icons.Rounded.AutoAwesome,
                    enabled = !state.aiRunning,
                )
            }
        }
        if (showAiSetup && aiAvailability != Availability.ACTIVE) {
            item { FeatureGateCard(OnlineFeature.AI_ANALYSIS, aiAvailability, viewModel::enableAi, onOpenPremium) }
        }
        state.aiResult?.let { result -> item { AiResultCard(result) } }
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
                "Offline rules cannot catch every new scam. Turn on online checks in Settings for live threat feeds, and if a message pressures you to act, verify it through an official channel.",
                icon = Icons.Rounded.CloudOff,
            )
        }
    }
}

@Composable
private fun AiResultCard(result: OnlineResult<AiVerdict>) {
    when (result) {
        is OnlineResult.Success -> CsCard {
            val verdict = result.value
            Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                StatusRow(
                    when (verdict.verdict) {
                        AiVerdict.Verdict.SCAM -> CheckStatus.DANGER
                        AiVerdict.Verdict.SUSPICIOUS -> CheckStatus.WARNING
                        AiVerdict.Verdict.LIKELY_SAFE -> CheckStatus.CLEAN
                    },
                    "AI: ${verdict.verdict.label} (${verdict.confidence} confidence)",
                    verdict.explanation,
                )
                if (verdict.tactics.isNotEmpty()) {
                    Text("Tactics: ${verdict.tactics.joinToString()}", style = MaterialTheme.typography.bodySmall)
                }
                verdict.advice.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
                Text(
                    "AI can be wrong. Numbers, links and e-mail addresses were removed before sending, and the text is not stored.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        else -> result.problemMessage()?.let { InfoBanner(it, icon = Icons.Rounded.AutoAwesome, tint = MaterialTheme.colorScheme.error) }
    }
}
