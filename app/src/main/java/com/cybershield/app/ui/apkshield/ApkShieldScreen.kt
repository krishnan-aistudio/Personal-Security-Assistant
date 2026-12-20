package com.cybershield.app.ui.apkshield

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.apkshield.ApkInspector
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsHeroCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.ErrorState
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.RiskBadge
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.privacy.AppIcon
import com.cybershield.app.ui.result.FindingsCard
import com.cybershield.app.ui.result.RecommendationCard
import com.cybershield.app.ui.result.RiskSummaryCard
import com.cybershield.app.ui.theme.CsTheme
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.app.ui.util.openAppSettings
import com.cybershield.domain.engine.apk.ApkScanResult

/** Scam app shield: checks APK files before install and installed apps for scam patterns. */
@Composable
fun ApkShieldScreen(
    onBack: () -> Unit,
    viewModel: ApkShieldViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri?.let(viewModel::checkFile)
    }
    val uninstaller = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        viewModel.scanInstalledApps()
    }
    val pickApk = { picker.launch(arrayOf(ApkInspector.APK_MIME, "application/octet-stream")) }

    CsScreen(
        title = "Scam app shield",
        onBack = onBack,
        actions = { IconButton(onClick = viewModel::scanInstalledApps) { Icon(Icons.Rounded.Refresh, contentDescription = "Check apps again") } },
    ) {
        item {
            CsHeroCard {
                Text("Stop fake app files before they install", style = MaterialTheme.typography.titleLarge, color = CsTheme.colors.onHero)
                Text(
                    "Scammers send apps disguised as wedding cards, court summons, e-Challans and electricity notices. " +
                        "Check any .apk file here first, and see if an installed app shows scam or predatory-loan signs.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = CsTheme.colors.onHero.copy(alpha = 0.8f),
                )
                Spacer(Modifier.size(Spacing.lg))
                CsPrimaryButton("Check an APK file", onClick = pickApk, icon = Icons.Rounded.FolderOpen, loading = state.checkingFile)
            }
        }

        state.fileError?.let { error -> item { InfoBanner(error, icon = Icons.Rounded.Info, tint = CsTheme.colors.riskHigh) } }
        if (state.checkingFile) item { LoadingState("Checking the file…") }
        state.file?.let { file -> fileResult(file, onDelete = viewModel::deleteFile, onDismiss = viewModel::dismissFile) }

        item { SectionHeader("Installed apps") }
        when {
            state.scanningApps -> item { LoadingState("Looking for scam app patterns…") }
            state.appsError -> item {
                ErrorState("Couldn't read installed apps", "Android didn't return the app list. Please try again.", onRetry = viewModel::scanInstalledApps)
            }
            state.flaggedApps.isEmpty() -> item {
                CsCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = CsTheme.colors.riskLow)
                        Spacer(Modifier.width(Spacing.sm))
                        Text(
                            "No scam app patterns found in ${state.appsChecked} apps.",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            }
            else -> {
                item {
                    Text(
                        "${state.flaggedApps.size} of ${state.appsChecked} apps need a look.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                items(state.flaggedApps, key = { it.facts.packageName ?: it.displayName }) { result ->
                    FlaggedAppCard(
                        result,
                        onUninstall = {
                            result.facts.packageName?.let { pkg ->
                                uninstaller.launch(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")))
                            }
                        },
                        onAppInfo = { result.facts.packageName?.let { context.openAppSettings(it) } },
                    )
                }
            }
        }
        item {
            InfoBanner(
                "Checks run on your phone and nothing is uploaded. CyberShield sees apps with an icon, plus any app that can read SMS, " +
                    "notifications or your screen, or act as device admin, which is how hidden scam apps work.",
                icon = Icons.Rounded.CloudOff,
            )
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.fileResult(
    file: ApkFileState,
    onDelete: () -> Unit,
    onDismiss: () -> Unit,
) {
    val result = file.result
    val assessment = result.assessment
    item {
        RiskSummaryCard(
            score = assessment.score,
            level = assessment.level,
            headline = assessment.recommendation.headline,
            subtitle = listOfNotNull(result.facts.fileName, result.facts.appLabel?.let { "App name: $it" }).joinToString(" · "),
        )
    }
    if (result.shouldQuarantine) {
        item {
            CsCard(containerColor = MaterialTheme.colorScheme.errorContainer) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Block, contentDescription = null, tint = MaterialTheme.colorScheme.onErrorContainer)
                    Spacer(Modifier.width(Spacing.sm))
                    Text(
                        when {
                            file.deleted -> "Deleted. The file is gone from your phone."
                            file.deletable -> "Blocked. Delete this file so it can't be installed by mistake."
                            else -> "Blocked. Don't install it, and delete it from the chat or Downloads folder it came from."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }
        }
    }
    item { FindingsCard(assessment.findings, assessment.level) }
    item { RecommendationCard(assessment.recommendation) }
    item {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            if (file.deletable && !file.deleted) {
                CsPrimaryButton("Delete file", onClick = onDelete, icon = Icons.Rounded.Delete, modifier = Modifier.weight(1f))
            }
            CsSecondaryButton("Done", onClick = onDismiss, modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun FlaggedAppCard(result: ApkScanResult, onUninstall: () -> Unit, onAppInfo: () -> Unit) {
    CsCard(contentPadding = Spacing.md) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            result.facts.packageName?.let { AppIcon(it) }
            Spacer(Modifier.width(Spacing.md))
            Column(Modifier.weight(1f)) {
                Text(result.displayName, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    result.facts.packageName.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            RiskBadge(result.assessment.level)
        }
        Spacer(Modifier.size(Spacing.sm))
        result.assessment.findings.filter { it.points > 0 }.take(4).forEach {
            Text("• ${it.title}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.size(Spacing.sm))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Spacing.sm)) {
            if (result.shouldQuarantine) {
                CsPrimaryButton("Uninstall", onClick = onUninstall, icon = Icons.Rounded.Delete, modifier = Modifier.weight(1f))
            }
            CsSecondaryButton("App info", onClick = onAppInfo, icon = Icons.Rounded.Settings, modifier = Modifier.weight(1f))
        }
    }
}
