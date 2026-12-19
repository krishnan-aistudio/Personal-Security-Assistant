package com.cybershield.app.ui.history

import android.text.format.DateUtils
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.HistoryToggleOff
import androidx.compose.material.icons.rounded.IosShare
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.EmptyState
import com.cybershield.app.ui.components.IconBadge
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.RiskBadge
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.shareText
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.model.ScanType

val ScanType.icon: ImageVector
    get() = when (this) {
        ScanType.URL -> Icons.Rounded.Link
        ScanType.SMS -> Icons.Rounded.Sms
        ScanType.QR -> Icons.Rounded.QrCode2
    }

val ScanType.label: String
    get() = when (this) {
        ScanType.URL -> "Links"
        ScanType.SMS -> "Messages"
        ScanType.QR -> "QR codes"
    }

@Composable
fun ScanRecordRow(record: ScanRecord, onClick: () -> Unit, modifier: Modifier = Modifier) {
    CsCard(modifier = modifier, onClick = onClick, contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconBadge(record.scanType.icon, tint = CsTheme.colors.forRisk(record.riskLevel))
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Spacing.xxs)) {
                Text(record.resultSummary, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(
                    DateUtils.getRelativeTimeSpanString(record.scannedAt).toString(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(Spacing.sm))
            RiskBadge(record.riskLevel)
        }
    }
}

@Composable
fun HistoryScreen(
    onBack: () -> Unit,
    onOpenItem: (Long) -> Unit,
    onOpenPremium: () -> Unit,
    onStartScan: () -> Unit,
    viewModel: HistoryViewModel = hiltViewModel(),
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var confirmClear by remember { mutableStateOf(false) }

    CsScreen(
        title = "Scan history",
        onBack = onBack,
        actions = {
            IconButton(onClick = { if (state.canExport) context.shareText(viewModel.exportCsv(), "CyberShield history") else onOpenPremium() }) {
                Icon(Icons.Rounded.IosShare, contentDescription = if (state.canExport) "Export history" else "Export history (Premium)")
            }
            if (state.records.isNotEmpty()) {
                IconButton(onClick = { confirmClear = true }) { Icon(Icons.Rounded.DeleteSweep, contentDescription = "Clear history") }
            }
        },
    ) {
        if (!state.historyEnabled) {
            item { InfoBanner("Saving history is off. New scans are not recorded. You can change this in Settings.", icon = Icons.Rounded.HistoryToggleOff) }
        }
        item {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                FilterChip(selected = state.filter == null, onClick = { viewModel.setFilter(null) }, label = { Text("All") })
                ScanType.entries.forEach { type ->
                    FilterChip(
                        selected = state.filter == type,
                        onClick = { viewModel.setFilter(type) },
                        label = { Text(type.label) },
                        leadingIcon = { Icon(type.icon, contentDescription = null) },
                    )
                }
            }
        }
        when {
            state.loading -> item { LoadingState("Loading history…") }
            state.records.isEmpty() -> item {
                EmptyState(
                    icon = Icons.Rounded.History,
                    title = if (state.filter == null) "No scans yet" else "No ${state.filter!!.label.lowercase()} scanned yet",
                    message = "Results of your scans appear here. Only redacted summaries are stored, never the original link or message.",
                    actionLabel = "Start a scan",
                    onAction = onStartScan,
                )
            }
            else -> items(state.records, key = { it.id }) { record ->
                ScanRecordRow(record, onClick = { onOpenItem(record.id) }, modifier = Modifier.animateItem())
            }
        }
        item {
            InfoBanner(
                "History is kept for ${state.retentionDays} days and never leaves your phone. Query values in links are masked.",
                icon = Icons.Rounded.Lock,
            )
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Clear all history?") },
            text = { Text("This permanently deletes every saved scan result on this phone.") },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.clearAll()
                    confirmClear = false
                }) { Text("Delete all") }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } },
        )
    }
}
