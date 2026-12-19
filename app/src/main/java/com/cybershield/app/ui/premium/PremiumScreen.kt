package com.cybershield.app.ui.premium

import android.app.Activity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WorkspacePremium
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsTextButton
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.theme.CsColors
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.premium.PremiumFeature
import com.cybershield.domain.premium.SubscriptionStatus
import java.text.DateFormat
import java.util.Date

@Composable
fun PremiumScreen(onBack: () -> Unit, viewModel: PremiumViewModel = hiltViewModel()) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val activity = LocalContext.current as? Activity

    CsScreen(title = "CyberShield Premium", onBack = onBack) {
        item {
            CsHeroCard {
                Icon(Icons.Rounded.WorkspacePremium, contentDescription = null, tint = CsColors.Teal400, modifier = Modifier.size(40.dp))
                Spacer(Modifier.size(Spacing.sm))
                Text(
                    if (state.isPremium) "Premium is active" else "Go further with Premium",
                    style = MaterialTheme.typography.headlineSmall,
                    color = CsTheme.colors.onHero,
                )
                val expiresAt = (state.status as? SubscriptionStatus.Active)?.expiresAtMillis
                Text(
                    when {
                        expiresAt != null -> "Valid until ${DateFormat.getDateInstance().format(Date(expiresAt))}"
                        state.isPremium -> "Thank you for supporting private, offline security."
                        else -> "Support CyberShield and unlock extra tools. Scanning and protection always stay free."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = CsTheme.colors.onHero.copy(alpha = 0.8f),
                )
            }
        }
        if (state.isTestBilling) {
            item {
                InfoBanner(
                    "Development build: purchases are simulated on this device and no money is charged.",
                    icon = Icons.Rounded.Science,
                    tint = CsTheme.colors.riskMedium,
                )
            }
        }
        item {
            CsCard {
                Text("Always free", style = MaterialTheme.typography.titleMedium)
                listOf("Link, SMS and QR scanning", "App permission checker", "All Learn guides and tips").forEach {
                    Spacer(Modifier.size(Spacing.xs))
                    FeatureRow(it, Icons.Rounded.Shield)
                }
                Spacer(Modifier.size(Spacing.md))
                Text("Premium adds", style = MaterialTheme.typography.titleMedium)
                PremiumFeature.entries.forEach {
                    Spacer(Modifier.size(Spacing.xs))
                    FeatureRow("${it.title}: ${it.description}", Icons.Rounded.CheckCircle)
                }
            }
        }
        if (!state.isPremium) {
            items(state.plans, key = { it.productId }) { plan ->
                val selected = plan.productId == state.selectedPlanId
                Card(
                    modifier = Modifier.fillMaxWidth().selectable(selected = selected, role = Role.RadioButton) { viewModel.select(plan) },
                    shape = MaterialTheme.shapes.large,
                    border = BorderStroke(if (selected) 2.dp else 1.dp, if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Row(Modifier.fillMaxWidth().padding16(), verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = selected, onClick = null)
                        Spacer(Modifier.width(Spacing.sm))
                        Column(Modifier.weight(1f)) {
                            Text(plan.title, style = MaterialTheme.typography.titleMedium)
                            Text(plan.billingPeriod, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(plan.formattedPrice, style = MaterialTheme.typography.titleLarge)
                    }
                }
            }
            item {
                CsPrimaryButton(
                    text = "Continue",
                    onClick = { viewModel.purchase(activity) },
                    loading = state.busy,
                    enabled = state.selectedPlanId != null,
                )
            }
        }
        state.message?.let { message -> item { InfoBanner(message, icon = Icons.Rounded.CheckCircle) } }
        item {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Spacing.xs)) {
                CsTextButton("Restore purchases", onClick = viewModel::restore)
                if (state.isTestBilling && state.isPremium) {
                    CsTextButton("Remove test subscription", onClick = viewModel::cancelTestSubscription)
                }
                Text(
                    "Subscriptions are managed by Google Play and can be cancelled at any time in the Play Store.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private fun Modifier.padding16() = this.then(Modifier.padding(Spacing.lg))

@Composable
private fun FeatureRow(text: String, icon: androidx.compose.ui.graphics.vector.ImageVector) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(Spacing.sm))
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}
