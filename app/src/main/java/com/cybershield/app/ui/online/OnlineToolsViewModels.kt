package com.cybershield.app.ui.online

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.online.AlertDto
import com.cybershield.app.data.online.AlertScheduler
import com.cybershield.app.data.online.Availability
import com.cybershield.app.data.online.BackupManager
import com.cybershield.app.data.online.BreachDto
import com.cybershield.app.data.online.NumberLookup
import com.cybershield.app.data.online.OnlineFeatureAccess
import com.cybershield.app.data.online.OnlinePreferences
import com.cybershield.app.data.online.OnlineProtectionRepository
import com.cybershield.app.data.online.OnlineSettingsRepository
import com.cybershield.domain.online.NumberReportCategory
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
import com.cybershield.domain.online.WifiSafetyReport
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

/** State shared by every online tool screen: availability per feature and a way to turn one on. */
abstract class OnlineToolViewModel(
    access: OnlineFeatureAccess,
    protected val settings: OnlineSettingsRepository,
) : ViewModel() {
    val availability: StateFlow<Map<OnlineFeature, Availability>> =
        access.observe().stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyMap())

    open fun enable(feature: OnlineFeature) {
        viewModelScope.launch { settings.setFeatureEnabled(feature, true) }
    }
}

data class ToolState<T>(val loading: Boolean = false, val result: OnlineResult<T>? = null)

@HiltViewModel
class OnlineToolsHubViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
) : OnlineToolViewModel(access, settings)

@HiltViewModel
class PasswordCheckViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
    private val online: OnlineProtectionRepository,
) : OnlineToolViewModel(access, settings) {
    private val _state = MutableStateFlow(ToolState<Int>())
    val state = _state.asStateFlow()

    fun check(password: String) {
        if (password.isEmpty() || _state.value.loading) return
        _state.value = ToolState(loading = true)
        viewModelScope.launch { _state.value = ToolState(result = online.passwordTimesSeen(password)) }
    }

    fun clear() { _state.value = ToolState() }
}

@HiltViewModel
class EmailBreachViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
    private val online: OnlineProtectionRepository,
) : OnlineToolViewModel(access, settings) {
    private val _state = MutableStateFlow(ToolState<List<BreachDto>>())
    val state = _state.asStateFlow()

    fun check(email: String) {
        if (!EMAIL.matches(email.trim()) || _state.value.loading) {
            _state.value = ToolState(result = OnlineResult.Failure("Enter a valid e-mail address."))
            return
        }
        _state.value = ToolState(loading = true)
        viewModelScope.launch { _state.value = ToolState(result = online.emailBreaches(email)) }
    }

    private companion object {
        val EMAIL = Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]{2,}$")
    }
}

data class NumberUiState(
    val lookup: ToolState<NumberLookup> = ToolState(),
    val reporting: Boolean = false,
    val reportMessage: String? = null,
)

@HiltViewModel
class NumberCheckViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
    private val online: OnlineProtectionRepository,
) : OnlineToolViewModel(access, settings) {
    private val _state = MutableStateFlow(NumberUiState())
    val state = _state.asStateFlow()

    fun lookup(number: String) {
        if (number.isBlank() || _state.value.lookup.loading) return
        _state.value = NumberUiState(lookup = ToolState(loading = true))
        viewModelScope.launch { _state.update { it.copy(lookup = ToolState(result = online.lookupNumber(number))) } }
    }

    fun report(number: String, category: NumberReportCategory) {
        if (_state.value.reporting) return
        _state.update { it.copy(reporting = true, reportMessage = null) }
        viewModelScope.launch {
            val result = online.reportNumber(number, category)
            _state.update {
                it.copy(
                    reporting = false,
                    reportMessage = result.problemMessage() ?: "Thank you. Your report helps protect other CyberShield users.",
                )
            }
            if (result is OnlineResult.Success) lookup(number)
        }
    }
}

@HiltViewModel
class WifiCheckViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
    private val online: OnlineProtectionRepository,
) : OnlineToolViewModel(access, settings) {
    private val _state = MutableStateFlow(ToolState<WifiSafetyReport>())
    val state = _state.asStateFlow()

    fun check() {
        if (_state.value.loading) return
        _state.value = ToolState(loading = true)
        viewModelScope.launch { _state.value = ToolState(result = online.wifiCheck()) }
    }

    override fun enable(feature: OnlineFeature) {
        viewModelScope.launch {
            settings.setFeatureEnabled(feature, true)
            _state.value = ToolState(loading = true)
            _state.value = ToolState(result = online.wifiCheck())
        }
    }
}

data class AlertsUiState(val alerts: ToolState<List<AlertDto>> = ToolState(), val region: String = OnlinePreferences.defaultRegion())

@HiltViewModel
class ScamAlertsViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
    private val online: OnlineProtectionRepository,
    private val scheduler: AlertScheduler,
) : OnlineToolViewModel(access, settings) {
    private val _state = MutableStateFlow(AlertsUiState())
    val state = _state.asStateFlow()

    init { refresh() }

    fun refresh() {
        viewModelScope.launch {
            val region = settings.current().alertRegion
            _state.value = AlertsUiState(ToolState(loading = true), region)
            val result = online.alerts()
            _state.value = AlertsUiState(ToolState(result = result), region)
            (result as? OnlineResult.Success)?.value?.maxOfOrNull { it.id }?.let { settings.setLastAlertId(it) }
        }
    }

    fun setRegion(region: String) {
        viewModelScope.launch {
            val old = settings.current().alertRegion
            if (old == region) return@launch
            settings.setAlertRegion(region)
            scheduler.changeRegion(old, region)
            refresh()
        }
    }

    override fun enable(feature: OnlineFeature) {
        viewModelScope.launch {
            settings.setFeatureEnabled(feature, true)
            scheduler.enable()
            refresh()
        }
    }
}

data class BackupUiState(
    val working: Boolean = false,
    val message: String? = null,
    val recoveryCode: String? = null,
    val lastBackupAt: Long = 0,
)

@HiltViewModel
class BackupViewModel @Inject constructor(
    access: OnlineFeatureAccess,
    settings: OnlineSettingsRepository,
    private val backups: BackupManager,
) : OnlineToolViewModel(access, settings) {
    private val _state = MutableStateFlow(BackupUiState())
    val state = _state.asStateFlow()

    init {
        viewModelScope.launch {
            val prefs = settings.current()
            _state.update { it.copy(recoveryCode = prefs.backupCode, lastBackupAt = prefs.lastBackupAt) }
        }
    }

    fun backUp() = run {
        when (val result = backups.backUp()) {
            is OnlineResult.Success -> BackupUiState(
                message = "Backed up ${result.value.records} history item(s).",
                recoveryCode = result.value.recoveryCode,
                lastBackupAt = result.value.at,
            )
            else -> _state.value.copy(message = result.problemMessage())
        }
    }

    fun restore(code: String) = run {
        when (val result = backups.restore(code)) {
            is OnlineResult.Success -> {
                val prefs = settings.current()
                BackupUiState(message = "Restored ${result.value.restoredRecords} history item(s) and your settings.", recoveryCode = prefs.backupCode, lastBackupAt = prefs.lastBackupAt)
            }
            else -> _state.value.copy(message = result.problemMessage())
        }
    }

    fun delete() = run {
        when (val result = backups.deleteBackup()) {
            is OnlineResult.Success -> BackupUiState(message = "Your cloud backup was deleted.")
            else -> _state.value.copy(message = result.problemMessage())
        }
    }

    private fun run(block: suspend () -> BackupUiState) {
        if (_state.value.working) return
        _state.update { it.copy(working = true, message = null) }
        viewModelScope.launch { _state.value = block().copy(working = false) }
    }
}
