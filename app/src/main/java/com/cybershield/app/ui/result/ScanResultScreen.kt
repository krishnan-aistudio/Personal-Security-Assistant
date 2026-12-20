package com.cybershield.app.ui.result

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.cybershield.app.ui.online.StatusRow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.CsTextButton
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.RiskDot
import com.cybershield.app.ui.components.label
import com.cybershield.app.ui.navigation.QrScanRoute
import com.cybershield.app.ui.navigation.SmsScanRoute
import com.cybershield.app.ui.navigation.UrlScanRoute
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.openInBrowser
import com.cybershield.domain.engine.scoring.DefaultRiskScoringEngine
import com.cybershield.domain.model.QrContent
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.UrlScanResult
import com.cybershield.domain.usecase.ScanOutcome
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

private const val OFFLINE_NOTE =
    "CyberShield checks offline using built-in rules. It cannot detect newly reported threats, so always stay cautious."

private const val ONLINE_NOTE =
    "This result includes live online checks. New scams appear every day, so stay cautious even when nothing was found."

@Composable
private fun OnlineChecksCard(online: OnlineChecksUi, onOpenSettings: () -> Unit) {
    CsCard {
        Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            Text("Online checks", style = MaterialTheme.typography.titleSmall)
            when (online) {
                OnlineChecksUi.Hidden -> Unit
                OnlineChecksUi.Off -> {
                    Text(
                        "Check this link against live threat feeds, see where it really leads and how old the website is. Off until you turn it on.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    CsSecondaryButton("Set up online checks", onClick = onOpenSettings, icon = Icons.Rounded.Public)
                }
                OnlineChecksUi.Running -> Row(verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(Spacing.sm))
                    Text("Checking online…", style = MaterialTheme.typography.bodyMedium)
                }
                is OnlineChecksUi.Done -> {
                    if (online.outcomes.isEmpty()) {
                        Text("No online checks could run for this link.", style = MaterialTheme.typography.bodyMedium)
                    }
                    online.outcomes.forEach { StatusRow(it.status, it.feature.title, it.summary) }
                }
            }
        }
    }
}

@Composable
fun ScanResultScreen(
    onOpenOnlineSettings: () -> Unit,
    resultKey: String?,
    historyId: Long?,
    onBack: () -> Unit,
    onOpenArticle: (String) -> Unit,
    onScanAnother: (Any) -> Unit,
    viewModel: ScanResultViewModel = hiltViewModel(),
) {
    LaunchedEffect(resultKey, historyId) { viewModel.load(resultKey, historyId) }
    val state by viewModel.state.collectAsStateWithLifecycle()
    val onlineChecks by viewModel.onlineChecks.collectAsStateWithLifecycle()
    LifecycleResumeEffect(viewModel) {
        // Picks up online checks the user just turned on in settings.
        if (onlineChecks is OnlineChecksUi.Off) viewModel.refreshOnline()
        onPauseOrDispose { }
    }
    val snackbar = remember { SnackbarHostState() }

    CsScreen(
        title = "Scan result",
        onBack = onBack,
        snackbarHostState = snackbar,
        actions = {
            if (state is ScanResultUiState.Stored) {
                IconButton(onClick = { viewModel.deleteStored(onBack) }) {
                    Icon(Icons.Rounded.Delete, contentDescription = "Delete from history")
                }
            }
        },
    ) {
        when (val s = state) {
            ScanResultUiState.Loading -> item { LoadingState("Loading result…") }
            ScanResultUiState.NotFound -> item {
                ErrorState(
                    title = "Result no longer available",
                    message = "For privacy, full results are kept in memory only. Please scan again.",
                    onRetry = onBack,
                    retryLabel = "Go back",
                )
            }
            is ScanResultUiState.Stored -> {
                val record = s.record
                item {
                    RiskSummaryCard(
                        score = record.riskScore,
                        level = record.riskLevel,
                        headline = record.resultSummary,
                        subtitle = "${record.scanType.title} • ${DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(record.scannedAt))}",
                    )
                }
                item { FindingsCard(record.findings, record.riskLevel) }
                // Recommendations depend only on scan type and level, so they are rebuilt for stored scans.
                item { RecommendationCard(recommendationFor(record.scanType, record.riskLevel)) }
                item {
                    InfoBanner(
                        "History keeps only a redacted summary. The original link or message was not saved, so it cannot be opened from here.",
                        icon = Icons.Rounded.Lock,
                    )
                }
                item { LearnMoreRow(record.scanType, onOpenArticle) }
            }
            is ScanResultUiState.Fresh -> freshResult(s.outcome, onlineChecks, onOpenOnlineSettings, onOpenArticle, onScanAnother, snackbar)
        }
    }
}

private val ScanType.title: String
    get() = when (this) {
        ScanType.URL -> "Link check"
        ScanType.SMS -> "Message check"
        ScanType.QR -> "QR code check"
    }

private val recommendations = DefaultRiskScoringEngine()

private fun recommendationFor(type: ScanType, level: RiskLevel) = recommendations.recommendationFor(type, level)

private fun androidx.compose.foundation.lazy.LazyListScope.freshResult(
    outcome: ScanOutcome,
    online: OnlineChecksUi,
    onOpenOnlineSettings: () -> Unit,
    onOpenArticle: (String) -> Unit,
    onScanAnother: (Any) -> Unit,
    snackbar: SnackbarHostState,
) {
    val (type, offlineAssessment) = when (outcome) {
        is ScanOutcome.Url -> ScanType.URL to outcome.result.assessment
        is ScanOutcome.Sms -> ScanType.SMS to outcome.result.assessment
        is ScanOutcome.Qr -> ScanType.QR to outcome.result.assessment
    }
    // When online checks ran, the score includes their findings, scored with the same rules.
    val assessment = (online as? OnlineChecksUi.Done)?.combined ?: offlineAssessment
    item {
        RiskSummaryCard(
            score = assessment.score,
            level = assessment.level,
            headline = assessment.recommendation.headline,
            subtitle = "${type.title} • ${assessment.findings.count { it.points > 0 }} warning sign(s) • score ${assessment.score}/100",
        )
    }
    when (outcome) {
        is ScanOutcome.Url -> item { DestinationCard(outcome.result, snackbar) }
        is ScanOutcome.Qr -> {
            item { QrContentCard(outcome.result.content, snackbar) }
            outcome.result.urlResult?.takeIf { it.url != null }?.let { url -> item { DestinationCard(url, snackbar) } }
        }
        is ScanOutcome.Sms -> {
            if (outcome.result.suspiciousPhrases.isNotEmpty()) item { PhrasesCard(outcome.result.suspiciousPhrases) }
            if (outcome.result.detectedUrls.isNotEmpty()) item { DetectedLinksCard(outcome.result.detectedUrls, snackbar) }
        }
    }
    if (online != OnlineChecksUi.Hidden) item { OnlineChecksCard(online, onOpenOnlineSettings) }
    item { FindingsCard(assessment.findings, assessment.level) }
    item { RecommendationCard(assessment.recommendation) }
    item {
        if (online is OnlineChecksUi.Done) {
            InfoBanner(ONLINE_NOTE, icon = Icons.Rounded.Public)
        } else {
            InfoBanner(OFFLINE_NOTE, icon = Icons.Rounded.CloudOff)
        }
    }
    if (outcome.historyId == null) {
        item { InfoBanner("Scan history is turned off, so this result was not saved.", icon = Icons.Rounded.Lock) }
    }
    item { LearnMoreRow(type, onOpenArticle) }
    item {
        CsSecondaryButton(
            text = "Scan another",
            icon = Icons.Rounded.Refresh,
            onClick = {
                onScanAnother(
                    when (type) {
                        ScanType.URL -> UrlScanRoute
                        ScanType.SMS -> SmsScanRoute
                        ScanType.QR -> QrScanRoute
                    },
                )
            },
        )
    }
    item { Spacer(Modifier.height(Spacing.lg)) }
}

/** Shows exactly where a link goes and lets the user decide whether to open it. */
@Composable
private fun DestinationCard(result: UrlScanResult, snackbar: SnackbarHostState) {
    val url = result.url ?: return
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    var confirm by remember { mutableStateOf(false) }
    val level = result.assessment.level
    val risky = level >= RiskLevel.HIGH

    CsCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Rounded.Link, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(Spacing.sm))
            Text("Destination", style = MaterialTheme.typography.titleMedium)
        }
        Spacer(Modifier.size(Spacing.sm))
        Text("Website", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(url.unicodeHost, style = MaterialTheme.typography.titleLarge)
        if (url.unicodeHost != url.host) {
            Text("Real address: ${url.host}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
        }
        Spacer(Modifier.size(Spacing.sm))
        Text("Full link", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SelectionContainer {
            Text(url.normalized, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, maxLines = 6)
        }
        Spacer(Modifier.size(Spacing.md))
        Row(horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            CsSecondaryButton(
                "Copy",
                icon = Icons.Rounded.ContentCopy,
                modifier = Modifier.weight(1f),
                onClick = {
                    scope.launch {
                        clipboard.setClipEntry(ClipEntry(android.content.ClipData.newPlainText("link", url.normalized)))
                        snackbar.showSnackbar("Link copied")
                    }
                },
            )
            if (risky) {
                CsTextButton("Open anyway", onClick = { confirm = true }, modifier = Modifier.weight(1f))
            } else {
                CsPrimaryButton("Open", icon = Icons.AutoMirrored.Rounded.OpenInNew, modifier = Modifier.weight(1f), onClick = { confirm = true })
            }
        }
    }

    if (confirm) {
        OpenLinkDialog(
            host = url.unicodeHost,
            fullUrl = url.normalized,
            level = level,
            onDismiss = { confirm = false },
            onConfirm = {
                confirm = false
                if (!context.openInBrowser(url.normalized)) scope.launch { snackbar.showSnackbar("No browser available to open this link") }
            },
        )
    }
}

@Composable
private fun OpenLinkDialog(host: String, fullUrl: String, level: RiskLevel, onDismiss: () -> Unit, onConfirm: () -> Unit) {
    val risky = level >= RiskLevel.HIGH
    var acknowledged by remember { mutableStateOf(!risky) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (risky) "Open a ${level.label.lowercase()} link?" else "Open this link?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                Text("You are about to open:", style = MaterialTheme.typography.bodyMedium)
                Text(host, style = MaterialTheme.typography.titleMedium)
                Text(fullUrl, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, maxLines = 4)
                if (risky) {
                    Text(
                        "CyberShield found strong signs of a scam. Do not enter passwords, OTPs, card or bank details on this site.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = acknowledged, onCheckedChange = { acknowledged = it })
                        Text("I understand the risk", style = MaterialTheme.typography.bodyMedium)
                    }
                } else {
                    Text(
                        "No warning signs were found, but offline checks can't catch every new threat.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = onConfirm, enabled = acknowledged) { Text(if (risky) "Open anyway" else "Open") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(if (risky) "Stay safe" else "Cancel") } },
    )
}

@Composable
private fun QrContentCard(content: QrContent, snackbar: SnackbarHostState) {
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()
    val (title, rows) = when (content) {
        is QrContent.Web -> "Website link" to emptyList()
        is QrContent.UpiPayment -> "UPI payment request" to listOfNotNull(
            content.payeeName?.let { "Payee name" to it },
            content.payeeAddress?.let { "UPI ID" to it },
            content.amount?.let { "Amount" to "₹$it" },
            content.note?.let { "Note" to it },
        )
        is QrContent.Wifi -> "Wi-Fi network" to listOfNotNull(
            content.ssid?.let { "Network" to it },
            "Security" to (content.security?.ifBlank { null } ?: "None (open network)"),
        )
        is QrContent.Phone -> "Phone number" to listOf("Number" to content.number)
        is QrContent.Sms -> "Text message" to listOfNotNull("To" to content.number, content.body?.let { "Message" to it })
        is QrContent.Email -> "Email address" to listOf("Address" to content.address)
        is QrContent.AppLink -> "App link" to listOf("Opens" to "${content.scheme}: link")
        is QrContent.Text -> "Plain text" to emptyList()
    }
    CsCard {
        Text("QR code contains", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(title, style = MaterialTheme.typography.titleLarge)
        rows.forEach { (label, value) ->
            Spacer(Modifier.size(Spacing.xs))
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            SelectionContainer { Text(value, style = MaterialTheme.typography.bodyLarge) }
        }
        if (content is QrContent.Text || content is QrContent.AppLink) {
            Spacer(Modifier.size(Spacing.xs))
            SelectionContainer { Text(content.raw.take(1000), style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace) }
        }
        if (content is QrContent.UpiPayment) {
            Spacer(Modifier.size(Spacing.sm))
            InfoBanner(
                "CyberShield never makes payments. If you trust this payee, open your UPI app and check the name and amount before entering your PIN.",
                icon = Icons.Rounded.Lock,
            )
        }
        Spacer(Modifier.size(Spacing.sm))
        CsTextButton("Copy contents", icon = Icons.Rounded.ContentCopy, onClick = {
            scope.launch {
                clipboard.setClipEntry(ClipEntry(android.content.ClipData.newPlainText("qr", content.raw)))
                snackbar.showSnackbar("Copied")
            }
        })
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PhrasesCard(phrases: List<String>) {
    CsCard {
        Text("Suspicious phrases", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.size(Spacing.sm))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            phrases.take(12).forEach { SuggestionChip(onClick = {}, label = { Text("\"$it\"", maxLines = 2) }) }
        }
    }
}

@Composable
private fun DetectedLinksCard(urls: List<UrlScanResult>, snackbar: SnackbarHostState) {
    var expanded by remember { mutableStateOf<Int?>(null) }
    CsCard {
        Text("Links in the message", style = MaterialTheme.typography.titleMedium)
        urls.forEachIndexed { index, result ->
            Spacer(Modifier.size(Spacing.sm))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                RiskDot(result.assessment.level)
                Spacer(Modifier.width(Spacing.sm))
                Column(Modifier.weight(1f)) {
                    Text(result.url?.unicodeHost ?: result.input, style = MaterialTheme.typography.titleSmall)
                    Text(
                        "${result.assessment.level.label} • ${result.assessment.score}/100",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                CsTextButton(if (expanded == index) "Hide" else "Details", onClick = { expanded = if (expanded == index) null else index })
            }
            if (expanded == index) DestinationCard(result, snackbar)
        }
    }
}

@Composable
private fun LearnMoreRow(type: ScanType, onOpenArticle: (String) -> Unit) {
    val (articleId, title) = when (type) {
        ScanType.URL -> "phishing" to "How to spot phishing links"
        ScanType.SMS -> "fake-bank-sms" to "Spotting fake banking messages"
        ScanType.QR -> "qr-scams" to "How QR code scams work"
    }
    CsTextButton("Learn: $title", icon = Icons.AutoMirrored.Rounded.MenuBook, onClick = { onOpenArticle(articleId) })
}
