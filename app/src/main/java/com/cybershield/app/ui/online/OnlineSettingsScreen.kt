package com.cybershield.app.ui.online

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.online.AlertScheduler
import com.cybershield.app.data.online.Availability
import com.cybershield.app.data.online.BackendClient
import com.cybershield.app.data.online.OnlineFeatureAccess
import com.cybershield.app.data.online.OnlinePreferences
import com.cybershield.app.data.online.OnlineSettingsRepository
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.SectionHeader
import com.cybershield.app.ui.theme.Spacing
import com.cybershield.domain.online.OnlineFeature
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

data class OnlineSettingsUiState(
    val prefs: OnlinePreferences = OnlinePreferences(),
    val availability: Map<OnlineFeature, Availability> = emptyMap(),
    val serverConfigured: Boolean = false,
)

@HiltViewModel
class OnlineSettingsViewModel @Inject constructor(
    private val settings: OnlineSettingsRepository,
    private val scheduler: AlertScheduler,
    access: OnlineFeatureAccess,
    backend: BackendClient,
) : ViewModel() {

    val state: StateFlow<OnlineSettingsUiState> = combine(settings.preferences, access.observe()) { prefs, availability ->
        OnlineSettingsUiState(prefs, availability, backend.isConfigured)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), OnlineSettingsUiState(serverConfigured = backend.isConfigured))

    fun setMaster(enabled: Boolean) = viewModelScope.launch {
        settings.setMasterEnabled(enabled)
        val alerts = settings.current().settings.enabledFeatures.contains(OnlineFeature.SCAM_ALERTS)
        if (alerts) if (enabled) scheduler.enable() else scheduler.disable()
    }

    fun setFeature(feature: OnlineFeature, enabled: Boolean) = viewModelScope.launch {
        settings.setFeatureEnabled(feature, enabled)
        if (feature == OnlineFeature.SCAM_ALERTS) if (enabled) scheduler.enable() else scheduler.disable()
    }

    fun resetIdentifier() = viewModelScope.launch { settings.resetInstallId() }

    fun turnEverythingOff() = viewModelScope.launch {
        scheduler.disable()
        settings.disableAll()
    }
}

@Composable
fun OnlineSettingsScreen(
    onBack: () -> Unit,
    onOpenPremium: () -> Unit,
    viewModel: OnlineSettingsViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val settings = state.prefs.settings
    var pendingConsent by remember { mutableStateOf<OnlineFeature?>(null) }
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }

    CsScreen(title = "Online protection", onBack = onBack) {
        item {
            InfoBanner(
                "CyberShield works fully offline. These optional checks use the internet to catch newly reported threats. " +
                    "Each one is off until you turn it on, and each shows exactly what it sends.",
                icon = Icons.Rounded.Lock,
            )
        }
        item {
            CsListItem(
                "Use online protection",
                subtitle = if (settings.masterEnabled) "Online checks you turned on below are active" else "Everything stays on this phone",
                icon = if (settings.masterEnabled) Icons.Rounded.Public else Icons.Rounded.CloudOff,
                trailing = { Switch(checked = settings.masterEnabled, onCheckedChange = viewModel::setMaster) },
            )
        }
        if (!state.serverConfigured) {
            item {
                InfoBanner(
                    "No CyberShield server is set up in this version of the app, so only the checks that talk directly to public services are available.",
                    icon = Icons.Rounded.Dns,
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item { SectionHeader("Checks") }
        OnlineFeature.entries.forEach { feature ->
            item(key = feature.name) {
                val availability = state.availability[feature]
                FeatureRow(
                    feature = feature,
                    checked = feature in settings.enabledFeatures,
                    masterOn = settings.masterEnabled,
                    availability = availability,
                    onToggle = { on ->
                        if (on) pendingConsent = feature else viewModel.setFeature(feature, false)
                    },
                    onOpenPremium = onOpenPremium,
                )
            }
        }

        item { SectionHeader("Privacy") }
        item {
            CsListItem(
                "Reset anonymous ID",
                subtitle = "A random ID, not linked to you or this phone, limits abuse and counts each scam report once. Reset it any time.",
                icon = Icons.Rounded.Fingerprint,
                onClick = viewModel::resetIdentifier,
            )
        }
        item {
            CsListItem(
                "Turn off all online features",
                subtitle = "Stops every online check and forgets the anonymous ID",
                icon = Icons.Rounded.CloudOff,
                iconTint = MaterialTheme.colorScheme.error,
                onClick = viewModel::turnEverythingOff,
            )
        }
    }

    pendingConsent?.let { feature ->
        ConsentDialog(
            feature = feature,
            onConfirm = {
                pendingConsent = null
                viewModel.setFeature(feature, true)
                if (feature == OnlineFeature.SCAM_ALERTS && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            },
            onDismiss = { pendingConsent = null },
        )
    }
}

@Composable
private fun FeatureRow(
    feature: OnlineFeature,
    checked: Boolean,
    masterOn: Boolean,
    availability: Availability?,
    onToggle: (Boolean) -> Unit,
    onOpenPremium: () -> Unit,
) {
    val blockedReason = when (availability) {
        Availability.NO_SERVER -> "Needs the CyberShield server (not set up)"
        Availability.NEEDS_PREMIUM -> "Premium feature. Tap to learn more"
        else -> null
    }
    CsCard(
        contentPadding = Spacing.md,
        onClick = if (availability == Availability.NEEDS_PREMIUM) onOpenPremium else null,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(Spacing.xxs)) {
                Text(feature.title, style = MaterialTheme.typography.titleSmall)
                Text(feature.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text(
                    blockedReason ?: "Sends: ${feature.whatIsSent}",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (blockedReason != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.width(Spacing.sm))
            Switch(
                checked = checked && masterOn && blockedReason == null,
                enabled = blockedReason == null,
                onCheckedChange = onToggle,
            )
        }
    }
}
