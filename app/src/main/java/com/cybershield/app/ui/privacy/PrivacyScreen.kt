package com.cybershield.app.ui.privacy

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.theme.CsColors
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.engine.permission.AppPermissionReport

@Composable
fun PrivacyScreen(
    onOpenApp: (String) -> Unit,
    onOpenPrivacyPolicy: () -> Unit,
    viewModel: PrivacyViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()

    CsScreen(
        title = "Privacy",
        actions = { IconButton(onClick = viewModel::refresh) { Icon(Icons.Rounded.Refresh, contentDescription = "Refresh") } },
    ) {
        item {
            CsHeroCard {
                Text("App permission check", style = MaterialTheme.typography.titleLarge, color = CsTheme.colors.onHero)
                Text(
                    "See which apps can use sensitive features. Having a permission does not mean an app is harmful; it shows where to look.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CsTheme.colors.onHero.copy(alpha = 0.8f),
                )
                Spacer(Modifier.size(Spacing.lg))
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    SummaryGroups.forEach { group ->
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Icon(group.icon, contentDescription = null, tint = CsColors.Teal400)
                            Text(
                                if (state.loading) "–" else "${state.countWith(group)}",
                                style = MaterialTheme.typography.titleMedium,
                                color = CsTheme.colors.onHero,
                            )
                            Text(group.title, style = MaterialTheme.typography.labelSmall, color = CsTheme.colors.onHero.copy(alpha = 0.7f))
                        }
                    }
                }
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
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                SummaryGroups.forEach { group ->
                    FilterChip(
                        selected = state.groupFilter == group,
                        onClick = { viewModel.onGroupFilter(group) },
                        label = { Text(group.title) },
                        leadingIcon = { Icon(group.icon, contentDescription = null, modifier = Modifier.size(18.dp)) },
                    )
                }
            }
        }
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Include system apps", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                Switch(checked = state.includeSystemApps, onCheckedChange = viewModel::onIncludeSystemApps)
            }
        }

        when {
            state.loading -> item { LoadingState("Checking installed apps…") }
            state.error -> item {
                ErrorState("Couldn't read installed apps", "Android didn't return the app list. Please try again.", onRetry = viewModel::refresh)
            }
            state.visible.isEmpty() -> item {
                EmptyState(
                    icon = Icons.Rounded.Apps,
                    title = "No matching apps",
                    message = "Try a different search or filter.",
                )
            }
            else -> {
                item { SectionHeader("${state.visible.size} apps") }
                items(state.visible, key = { it.app.packageName }) { report ->
                    AppRow(report, onClick = { onOpenApp(report.app.packageName) })
                }
            }
        }
        item {
            InfoBanner(
                "CyberShield only lists apps that appear in your app drawer, as Android's privacy rules require. It never asks for special access to see every package.",
                icon = Icons.Rounded.Info,
            )
        }
        item {
            CsListItem(
                "Privacy policy",
                subtitle = "What CyberShield does and never does with your data",
                icon = Icons.Rounded.Policy,
                onClick = onOpenPrivacyPolicy,
            )
        }
    }
}

@Composable
private fun AppRow(report: AppPermissionReport, onClick: () -> Unit) {
    CsCard(onClick = onClick, contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            AppIcon(report.app.packageName)
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f)) {
                Text(report.app.appName, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    report.priority.label,
                    style = MaterialTheme.typography.bodySmall,
                    color = report.priority.color(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.padding(top = 4.dp)) {
                    report.grantedGroups.take(7).forEach { group ->
                        Icon(group.icon, contentDescription = group.title, modifier = Modifier.size(16.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}
