package com.cybershield.app.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.automirrored.rounded.Rule
import androidx.compose.material.icons.rounded.WorkspacePremium
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.IconBadge
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.components.SeverityChip
import com.cybershield.app.ui.theme.ThemeMode
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.engine.sms.SmsRuleCategory

@Composable
fun SettingsScreen(
    onBack: () -> Unit,
    onOpenRules: () -> Unit,
    onOpenPremium: () -> Unit,
    onOpenAbout: () -> Unit,
    onOpenPrivacyPolicy: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenOnline: () -> Unit,
    viewModel: SettingsViewModel = hiltViewModel(),
) {
    val prefs by viewModel.prefs.collectAsStateWithLifecycle()
    var confirmDelete by remember { mutableStateOf(false) }

    CsScreen(title = "Settings", onBack = onBack) {
        item { SectionHeader("Appearance") }
        item {
            CsCard {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconBadge(Icons.Rounded.DarkMode)
                    Spacer(Modifier.width(Spacing.md))
                    Text("Theme", style = MaterialTheme.typography.titleSmall)
                }
                Spacer(Modifier.width(Spacing.sm))
                val modes = ThemeMode.entries
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(top = Spacing.md)) {
                    modes.forEachIndexed { index, mode ->
                        SegmentedButton(
                            selected = prefs.themeMode == mode,
                            onClick = { viewModel.setTheme(mode) },
                            shape = SegmentedButtonDefaults.itemShape(index, modes.size),
                        ) {
                            Text(
                                when (mode) {
                                    ThemeMode.SYSTEM -> "System"
                                    ThemeMode.LIGHT -> "Light"
                                    ThemeMode.DARK -> "Dark"
                                },
                            )
                        }
                    }
                }
            }
        }

        item { SectionHeader("Privacy") }
        item {
            CsListItem(
                "Save scan history",
                subtitle = "Stores redacted results only. Original links and messages are never saved.",
                icon = Icons.Rounded.History,
                trailing = { Switch(checked = prefs.saveHistory, onCheckedChange = viewModel::setSaveHistory) },
            )
        }
        item { CsListItem("View scan history", icon = Icons.Rounded.History, onClick = onOpenHistory) }
        item {
            CsListItem(
                "Delete all scan data",
                subtitle = "Removes every saved result from this phone",
                icon = Icons.Rounded.DeleteForever,
                iconTint = MaterialTheme.colorScheme.error,
                onClick = { confirmDelete = true },
            )
        }

        item { SectionHeader("Protection") }
        item {
            CsListItem(
                "Online protection",
                subtitle = "Optional live threat feeds, breach checks, scam alerts and more. Off by default.",
                icon = Icons.Rounded.Public,
                onClick = onOpenOnline,
            )
        }
        item { CsListItem("SMS detection rules", subtitle = "See the rules CyberShield uses", icon = Icons.AutoMirrored.Rounded.Rule, onClick = onOpenRules) }
        item { CsListItem("CyberShield Premium", icon = Icons.Rounded.WorkspacePremium, onClick = onOpenPremium) }

        item { SectionHeader("About") }
        item { CsListItem("Privacy policy", icon = Icons.Rounded.Policy, onClick = onOpenPrivacyPolicy) }
        item { CsListItem("About CyberShield", icon = Icons.Rounded.Info, onClick = onOpenAbout) }
        item {
            InfoBanner(
                "CyberShield has no account and no login. Scans run on your phone; online checks happen only if you turn them on.",
                icon = Icons.Rounded.Lock,
            )
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete all scan data?") },
            text = { Text("All saved scan results will be permanently removed from this phone.") },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.clearAllData()
                    confirmDelete = false
                }) { Text("Delete") }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}

@Composable
fun DetectionRulesScreen(
    onBack: () -> Unit,
    onOpenPremium: () -> Unit,
    viewModel: DetectionRulesViewModel = hiltViewModel(),
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val grouped = state.rules.groupBy { it.category }

    CsScreen(title = "SMS detection rules", onBack = onBack) {
        item {
            InfoBanner(
                "These ${state.rules.size} rules run fully offline. Each scam type counts once towards the score, using its strongest matching rule.",
                icon = Icons.Rounded.Info,
            )
        }
        if (!state.canTune) {
            item {
                CsListItem(
                    "Turn individual rules on or off with Premium",
                    subtitle = "All rules are always active on the free plan",
                    icon = Icons.Rounded.WorkspacePremium,
                    onClick = onOpenPremium,
                )
            }
        }
        SmsRuleCategory.entries.forEach { category ->
            val rules = grouped[category].orEmpty()
            if (rules.isEmpty()) return@forEach
            item(key = "h-" + category.name) { SectionHeader(category.title) }
            items(rules, key = { it.ruleCode }) { rule ->
                CsCard(contentPadding = Spacing.md) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Spacing.xxs)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(rule.ruleCode, style = MaterialTheme.typography.titleSmall)
                                Spacer(Modifier.width(Spacing.sm))
                                SeverityChip(rule.severity)
                            }
                            Text(category.explanation, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                        }
                        Switch(
                            checked = rule.enabled,
                            enabled = state.canTune,
                            onCheckedChange = { viewModel.setEnabled(rule.ruleCode, it) },
                        )
                    }
                }
            }
        }
        if (state.canTune) {
            item { CsSecondaryButton("Reset to default rules", onClick = viewModel::reset, icon = Icons.Rounded.Restore) }
        }
    }
}
