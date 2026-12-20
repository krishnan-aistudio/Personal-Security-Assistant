package com.cybershield.app.ui.online

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.Campaign
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.CloudUpload
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Email
import androidx.compose.material.icons.rounded.Flag
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Phone
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.foundation.layout.Row
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.data.online.Availability
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsSecondaryButton
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.LoadingState
import com.cybershield.app.ui.components.RiskBadge
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.components.severityColor
import com.cybershield.app.ui.components.severityIcon
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.online.CheckStatus
import com.cybershield.domain.online.NumberReportCategory
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.text.NumberFormat
import java.util.Date

/** The tools a person opens on purpose, as opposed to checks that run with a scan. */
enum class OnlineTool(val feature: OnlineFeature, val title: String, val subtitle: String) {
    PASSWORD(OnlineFeature.PASSWORD_BREACH, "Password breach check", "See if a password appears in known leaks, without sending it."),
    EMAIL(OnlineFeature.EMAIL_BREACH, "E-mail breach check", "Find out if your e-mail address was in a data breach."),
    NUMBER(OnlineFeature.SCAM_NUMBERS, "Scam number lookup", "Check a caller or SMS sender, and report scammers."),
    WIFI(OnlineFeature.WIFI_CHECK, "Wi-Fi safety check", "Spot open networks, login portals and DNS hijacking."),
    ALERTS(OnlineFeature.SCAM_ALERTS, "Scam alerts", "Warnings about scams spreading in your region."),
    BACKUP(OnlineFeature.CLOUD_BACKUP, "Encrypted backup", "Back up and restore history and settings."),
}

private val OnlineTool.icon
    get() = when (this) {
        OnlineTool.PASSWORD -> Icons.Rounded.Password
        OnlineTool.EMAIL -> Icons.Rounded.Email
        OnlineTool.NUMBER -> Icons.Rounded.Phone
        OnlineTool.WIFI -> Icons.Rounded.Wifi
        OnlineTool.ALERTS -> Icons.Rounded.Campaign
        OnlineTool.BACKUP -> Icons.Rounded.Backup
    }

@Composable
fun OnlineToolsScreen(
    onBack: () -> Unit,
    onOpenTool: (OnlineTool) -> Unit,
    onOpenSettings: () -> Unit,
    viewModel: OnlineToolsHubViewModel = hiltViewModel(),
) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    CsScreen(title = "Online tools", onBack = onBack) {
        item {
            InfoBanner(
                "These tools use the internet and are off until you turn them on. Each one tells you exactly what it sends first.",
                icon = Icons.Rounded.Lock,
            )
        }
        OnlineTool.entries.forEach { tool ->
            item(key = tool.name) {
                val status = when (availability[tool.feature]) {
                    Availability.ACTIVE -> "On"
                    Availability.OFF -> "Off"
                    Availability.NO_SERVER -> "Not available in this version"
                    Availability.NEEDS_PREMIUM -> "Premium"
                    null -> null
                }
                CsListItem(
                    tool.title,
                    subtitle = listOfNotNull(tool.subtitle, status).joinToString(" • "),
                    icon = tool.icon,
                    onClick = { onOpenTool(tool) },
                )
            }
        }
        item { CsSecondaryButton("Online protection settings", onClick = onOpenSettings, icon = Icons.Rounded.Settings) }
    }
}

@Composable
private fun <T> ResultProblem(result: OnlineResult<T>?) {
    result?.problemMessage()?.let { InfoBanner(it, icon = Icons.Rounded.Refresh, tint = MaterialTheme.colorScheme.error) }
}

// ---- Password ---------------------------------------------------------------------------------

@Composable
fun PasswordCheckScreen(onBack: () -> Unit, onOpenPremium: () -> Unit, viewModel: PasswordCheckViewModel = hiltViewModel()) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    val state by viewModel.state.collectAsStateWithLifecycle()
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    val feature = OnlineFeature.PASSWORD_BREACH

    CsScreen(title = "Password breach check", onBack = onBack) {
        item { FeatureGateCard(feature, availability[feature], { viewModel.enable(feature) }, onOpenPremium) }
        item {
            OutlinedTextField(
                value = password,
                onValueChange = { password = it; viewModel.clear() },
                label = { Text("Password") },
                singleLine = true,
                visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, imeAction = ImeAction.Done, autoCorrectEnabled = false),
                trailingIcon = {
                    IconButton(onClick = { visible = !visible }) {
                        Icon(if (visible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, contentDescription = if (visible) "Hide password" else "Show password")
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
        }
        item {
            CsPrimaryButton(
                "Check password",
                onClick = { viewModel.check(password) },
                icon = Icons.Rounded.Search,
                enabled = password.isNotEmpty() && availability[feature] == Availability.ACTIVE,
                loading = state.loading,
            )
        }
        when (val result = state.result) {
            is OnlineResult.Success -> item {
                CsCard {
                    if (result.value > 0) {
                        StatusRow(
                            CheckStatus.DANGER,
                            "Found in ${NumberFormat.getIntegerInstance().format(result.value)} data breaches",
                            "Criminals try leaked passwords first. Stop using this password everywhere and switch to a unique one, ideally from a password manager.",
                        )
                    } else {
                        StatusRow(
                            CheckStatus.CLEAN,
                            "Not found in known breaches",
                            "Good news. Make sure it is long, unique to one account, and protected with two-step verification.",
                        )
                    }
                }
            }
            else -> item { ResultProblem(result) }
        }
        item {
            InfoBanner(
                "Your password never leaves this phone. Only the first 5 characters of its SHA-1 fingerprint are sent to Have I Been Pwned, which returns hundreds of possible matches to compare here.",
                icon = Icons.Rounded.Key,
            )
        }
    }
}

// ---- E-mail -----------------------------------------------------------------------------------

@Composable
fun EmailBreachScreen(onBack: () -> Unit, onOpenPremium: () -> Unit, viewModel: EmailBreachViewModel = hiltViewModel()) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    val state by viewModel.state.collectAsStateWithLifecycle()
    var email by rememberSaveable { mutableStateOf("") }
    val feature = OnlineFeature.EMAIL_BREACH

    CsScreen(title = "E-mail breach check", onBack = onBack) {
        item { FeatureGateCard(feature, availability[feature], { viewModel.enable(feature) }, onOpenPremium) }
        item {
            CsTextField(
                value = email,
                onValueChange = { email = it },
                label = "E-mail address",
                placeholder = "you@example.com",
                keyboardType = KeyboardType.Email,
                onImeAction = { viewModel.check(email) },
            )
        }
        item {
            CsPrimaryButton(
                "Check e-mail",
                onClick = { viewModel.check(email) },
                icon = Icons.Rounded.Search,
                enabled = availability[feature] == Availability.ACTIVE,
                loading = state.loading,
            )
        }
        when (val result = state.result) {
            is OnlineResult.Success -> {
                val breaches = result.value
                item {
                    CsCard {
                        if (breaches.isEmpty()) {
                            StatusRow(CheckStatus.CLEAN, "No known breaches", "This address was not found in the breaches Have I Been Pwned knows about.")
                        } else {
                            StatusRow(
                                CheckStatus.DANGER,
                                "Found in ${breaches.size} breach${if (breaches.size == 1) "" else "es"}",
                                "Change the password on these sites and anywhere you reused it, and turn on two-step verification.",
                            )
                        }
                    }
                }
                breaches.take(30).forEach { breach ->
                    item(key = breach.name) {
                        CsCard(contentPadding = Spacing.md) {
                            Text(breach.title, style = MaterialTheme.typography.titleSmall)
                            Text(
                                listOf(breach.domain, breach.breachDate).filter { it.isNotBlank() }.joinToString(" • "),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (breach.dataClasses.isNotEmpty()) {
                                Text("Leaked: ${breach.dataClasses.take(6).joinToString()}", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
            else -> item { ResultProblem(result) }
        }
        item {
            InfoBanner(
                "The address is sent once over an encrypted connection to the CyberShield server, which asks Have I Been Pwned and does not store or log it.",
                icon = Icons.Rounded.Lock,
            )
        }
    }
}

// ---- Scam numbers -----------------------------------------------------------------------------

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NumberCheckScreen(onBack: () -> Unit, onOpenPremium: () -> Unit, viewModel: NumberCheckViewModel = hiltViewModel()) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    val state by viewModel.state.collectAsStateWithLifecycle()
    var number by rememberSaveable { mutableStateOf("") }
    var reporting by remember { mutableStateOf(false) }
    val feature = OnlineFeature.SCAM_NUMBERS
    val active = availability[feature] == Availability.ACTIVE

    CsScreen(title = "Scam number lookup", onBack = onBack) {
        item { FeatureGateCard(feature, availability[feature], { viewModel.enable(feature) }, onOpenPremium) }
        item {
            CsTextField(
                value = number,
                onValueChange = { number = it },
                label = "Phone number or SMS sender",
                placeholder = "98765 43210 or VM-HDFCBK",
                leadingIcon = Icons.Rounded.Phone,
                onImeAction = { viewModel.lookup(number) },
            )
        }
        item {
            CsPrimaryButton("Look up", onClick = { viewModel.lookup(number) }, icon = Icons.Rounded.Search, enabled = active && number.isNotBlank(), loading = state.lookup.loading)
        }
        when (val result = state.lookup.result) {
            is OnlineResult.Success -> item {
                val rep = result.value.reputation
                CsCard {
                    Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                        StatusRow(
                            rep.level,
                            when (rep.reports) {
                                0 -> "No reports for ${result.value.display}"
                                1 -> "1 person reported ${result.value.display}"
                                else -> "${rep.reports} people reported ${result.value.display}"
                            },
                            if (rep.reports == 0) "No reports does not mean safe. Scammers change numbers often." else null,
                        )
                        if (rep.categories.isNotEmpty()) {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(Spacing.xs)) {
                                rep.categories.entries.sortedByDescending { it.value }.forEach { (category, count) ->
                                    FilterChip(selected = false, onClick = {}, label = { Text("${category.label} ($count)") })
                                }
                            }
                        }
                        rep.lastReportedAtMillis?.let {
                            Text("Last reported ${DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(it))}", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
            else -> item { ResultProblem(result) }
        }
        item {
            CsSecondaryButton("Report this number as a scam", onClick = { reporting = true }, icon = Icons.Rounded.Flag, enabled = active && number.isNotBlank())
        }
        state.reportMessage?.let { item { InfoBanner(it, icon = Icons.Rounded.Flag) } }
        item {
            InfoBanner(
                "Only a one-way fingerprint of the number is sent, never the number itself. Reports are anonymous and each install counts once.",
                icon = Icons.Rounded.Lock,
            )
        }
    }

    if (reporting) {
        var category by remember { mutableStateOf(NumberReportCategory.BANK_FRAUD) }
        AlertDialog(
            onDismissRequest = { reporting = false },
            title = { Text("What kind of scam?") },
            text = {
                Column {
                    NumberReportCategory.entries.forEach { option ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = category == option, onClick = { category = option })
                            Text(option.label, style = MaterialTheme.typography.bodyMedium)
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    reporting = false
                    viewModel.report(number, category)
                }) { Text("Report") }
            },
            dismissButton = { TextButton(onClick = { reporting = false }) { Text("Cancel") } },
        )
    }
}

// ---- Wi-Fi ------------------------------------------------------------------------------------

@Composable
fun WifiCheckScreen(onBack: () -> Unit, onOpenPremium: () -> Unit, viewModel: WifiCheckViewModel = hiltViewModel()) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    val state by viewModel.state.collectAsStateWithLifecycle()
    val feature = OnlineFeature.WIFI_CHECK

    CsScreen(title = "Wi-Fi safety check", onBack = onBack) {
        item { FeatureGateCard(feature, availability[feature], { viewModel.enable(feature) }, onOpenPremium) }
        item {
            CsPrimaryButton("Check this network", onClick = viewModel::check, icon = Icons.Rounded.Wifi, enabled = availability[feature] == Availability.ACTIVE, loading = state.loading)
        }
        if (state.loading) item { LoadingState("Checking your network…") }
        when (val result = state.result) {
            is OnlineResult.Success -> {
                val report = result.value
                item {
                    CsCard {
                        Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                            RiskBadge(report.level)
                            report.findings.forEach { finding ->
                                Row(verticalAlignment = Alignment.Top) {
                                    Icon(severityIcon(finding.severity), contentDescription = null, tint = severityColor(finding.severity))
                                    Column(Modifier.padding(start = Spacing.sm)) {
                                        Text(finding.title, style = MaterialTheme.typography.titleSmall)
                                        Text(finding.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                }
                item {
                    CsCard {
                        Text("What to do", style = MaterialTheme.typography.titleSmall)
                        report.advice.forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
                    }
                }
            }
            else -> item { ResultProblem(result) }
        }
        item {
            InfoBanner(
                "CyberShield reads your network's security type (no location access) and looks up a few public test names to detect tampering. Nothing about you is sent.",
                icon = Icons.Rounded.Lock,
            )
        }
    }
}

// ---- Scam alerts ------------------------------------------------------------------------------

private val REGIONS = listOf("IN" to "India", "US" to "United States", "GB" to "United Kingdom", "AE" to "UAE", "SG" to "Singapore", "AU" to "Australia", "CA" to "Canada", "GLOBAL" to "Worldwide only")

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ScamAlertsScreen(onBack: () -> Unit, onOpenPremium: () -> Unit, viewModel: ScamAlertsViewModel = hiltViewModel()) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    val state by viewModel.state.collectAsStateWithLifecycle()
    val feature = OnlineFeature.SCAM_ALERTS

    CsScreen(title = "Scam alerts", onBack = onBack, actions = {
        IconButton(onClick = viewModel::refresh) { Icon(Icons.Rounded.Refresh, contentDescription = "Refresh") }
    }) {
        item { FeatureGateCard(feature, availability[feature], { viewModel.enable(feature) }, onOpenPremium) }
        item { SectionHeader("Region") }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(Spacing.xs)) {
                REGIONS.forEach { (code, name) ->
                    FilterChip(selected = state.region == code, onClick = { viewModel.setRegion(code) }, label = { Text(name) })
                }
            }
        }
        if (state.alerts.loading) item { LoadingState("Loading alerts…") }
        when (val result = state.alerts.result) {
            is OnlineResult.Success -> {
                if (result.value.isEmpty()) {
                    item { InfoBanner("No active scam alerts for this region right now.", icon = Icons.Rounded.Campaign) }
                }
                result.value.forEach { alert ->
                    item(key = alert.id) {
                        CsCard {
                            Column(verticalArrangement = Arrangement.spacedBy(Spacing.xs)) {
                                StatusRow(
                                    if (alert.severity == "critical") CheckStatus.DANGER else if (alert.severity == "info") CheckStatus.CLEAN else CheckStatus.WARNING,
                                    alert.title,
                                    DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(alert.createdAt * 1000)) + if (alert.region == "GLOBAL") " • Worldwide" else "",
                                )
                                Text(alert.body, style = MaterialTheme.typography.bodyMedium)
                                alert.link?.let { SelectionContainer { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) } }
                            }
                        }
                    }
                }
            }
            OnlineResult.Disabled, null -> Unit
            else -> item { ResultProblem(result) }
        }
        item {
            InfoBanner(
                "Alerts are fetched for your region only. When push is set up, your phone subscribes to a regional topic; no account or device ID is stored on the CyberShield server.",
                icon = Icons.Rounded.Lock,
            )
        }
    }
}

// ---- Backup -----------------------------------------------------------------------------------

@Composable
fun BackupScreen(onBack: () -> Unit, onOpenPremium: () -> Unit, viewModel: BackupViewModel = hiltViewModel()) {
    val availability by viewModel.availability.collectAsStateWithLifecycle()
    val state by viewModel.state.collectAsStateWithLifecycle()
    val feature = OnlineFeature.CLOUD_BACKUP
    val active = availability[feature] == Availability.ACTIVE
    var restoreCode by rememberSaveable { mutableStateOf("") }
    var confirmDelete by remember { mutableStateOf(false) }
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    CsScreen(title = "Encrypted backup", onBack = onBack) {
        item { FeatureGateCard(feature, availability[feature], { viewModel.enable(feature) }, onOpenPremium) }
        item {
            CsCard {
                Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                    Text("Back up this phone", style = MaterialTheme.typography.titleSmall)
                    Text(
                        if (state.lastBackupAt > 0) "Last backup: ${DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(state.lastBackupAt))}" else "No backup yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    CsPrimaryButton("Back up now", onClick = viewModel::backUp, icon = Icons.Rounded.CloudUpload, enabled = active, loading = state.working)
                }
            }
        }
        state.recoveryCode?.let { code ->
            item {
                CsCard {
                    Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                        Text("Your recovery code", style = MaterialTheme.typography.titleSmall)
                        SelectionContainer { Text(code, style = MaterialTheme.typography.titleMedium, fontFamily = FontFamily.Monospace) }
                        Text(
                            "Write this down and keep it safe. It is the only way to restore your backup, and nobody, including us, can recover it for you.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        CsSecondaryButton("Copy code", onClick = {
                            scope.launch { clipboard.setClipEntry(ClipEntry(android.content.ClipData.newPlainText("Recovery code", code))) }
                        }, icon = Icons.Rounded.ContentCopy)
                    }
                }
            }
        }
        item { SectionHeader("Restore on this phone") }
        item {
            CsTextField(value = restoreCode, onValueChange = { restoreCode = it }, label = "Recovery code", placeholder = "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX")
        }
        item {
            CsSecondaryButton("Restore backup", onClick = { viewModel.restore(restoreCode) }, icon = Icons.Rounded.CloudDownload, enabled = restoreCode.isNotBlank() && availability[feature] != Availability.NO_SERVER && availability[feature] != Availability.NEEDS_PREMIUM)
        }
        state.message?.let { item { InfoBanner(it, icon = Icons.Rounded.Backup) } }
        if (state.recoveryCode != null) {
            item {
                CsListItem(
                    "Delete cloud backup",
                    subtitle = "Removes the encrypted copy from the server",
                    icon = Icons.Rounded.DeleteForever,
                    iconTint = MaterialTheme.colorScheme.error,
                    onClick = { confirmDelete = true },
                )
            }
        }
        item {
            InfoBanner(
                "Backups are encrypted on this phone with a key made from your recovery code (AES-256). The server stores only unreadable data. History is already redacted before it is backed up.",
                icon = Icons.Rounded.Lock,
            )
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete cloud backup?") },
            text = { Text("The encrypted backup will be removed from the server. Your data on this phone stays.") },
            confirmButton = { TextButton(onClick = { confirmDelete = false; viewModel.delete() }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}
