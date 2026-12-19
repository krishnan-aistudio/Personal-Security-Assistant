package com.cybershield.app.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.ScanResultStore
import com.cybershield.app.data.prefs.UserPreferences
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.ui.theme.ThemeMode
import com.cybershield.domain.engine.sms.SmsDetectionRule
import com.cybershield.domain.premium.PremiumFeature
import com.cybershield.domain.premium.PremiumFeatureGate
import com.cybershield.domain.repository.ScanHistoryRepository
import com.cybershield.domain.repository.SecurityRuleRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val preferences: UserPreferencesRepository,
    private val history: ScanHistoryRepository,
    private val store: ScanResultStore,
) : ViewModel() {

    val prefs: StateFlow<UserPreferences> = preferences.preferences
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), UserPreferences(onboardingCompleted = true))

    fun setTheme(mode: ThemeMode) = viewModelScope.launch { preferences.setThemeMode(mode) }

    fun setSaveHistory(enabled: Boolean) = viewModelScope.launch { preferences.setSaveHistory(enabled) }

    fun clearAllData() = viewModelScope.launch {
        history.clear()
        store.clear()
    }
}

data class RulesUiState(
    val rules: List<SmsDetectionRule> = emptyList(),
    val canTune: Boolean = false,
)

@HiltViewModel
class DetectionRulesViewModel @Inject constructor(
    private val rules: SecurityRuleRepository,
    gate: PremiumFeatureGate,
) : ViewModel() {

    val uiState: StateFlow<RulesUiState> = combine(rules.observeSmsRules(), gate.observe(PremiumFeature.CUSTOM_RULE_TUNING)) { list, canTune ->
        RulesUiState(list, canTune)
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), RulesUiState())

    fun setEnabled(code: String, enabled: Boolean) = viewModelScope.launch {
        if (uiState.value.canTune) rules.setEnabled(code, enabled)
    }

    fun reset() = viewModelScope.launch { rules.resetToDefaults() }
}
