package com.cybershield.app.ui.privacy

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.InstalledAppsRepository
import com.cybershield.domain.engine.permission.AppPermissionReport
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import com.cybershield.app.data.online.Availability
import com.cybershield.app.data.online.OnlineFeatureAccess
import com.cybershield.app.data.online.OnlineProtectionRepository
import com.cybershield.app.data.online.OnlineSettingsRepository
import com.cybershield.app.ui.online.ToolState
import com.cybershield.domain.online.AppReputation
import com.cybershield.domain.online.OnlineFeature
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject

sealed interface AppDetailUiState {
    data object Loading : AppDetailUiState
    data class Loaded(val report: AppPermissionReport) : AppDetailUiState
    data object NotFound : AppDetailUiState
}

@HiltViewModel
class AppPermissionDetailViewModel @Inject constructor(
    private val apps: InstalledAppsRepository,
    private val online: OnlineProtectionRepository,
    private val onlineSettings: OnlineSettingsRepository,
    access: OnlineFeatureAccess,
) : ViewModel() {

    val reputationAvailability: StateFlow<Availability?> = access.observe().map { it[OnlineFeature.APP_REPUTATION] }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    private val _reputation = MutableStateFlow<ToolState<AppReputation>>(ToolState())
    val reputation: StateFlow<ToolState<AppReputation>> = _reputation.asStateFlow()

    fun enableReputation() = viewModelScope.launch { onlineSettings.setFeatureEnabled(OnlineFeature.APP_REPUTATION, true) }

    /** Looks up the app's installation file hash in VirusTotal. The file itself is never uploaded. */
    fun checkReputation(packageName: String) {
        if (_reputation.value.loading) return
        _reputation.value = ToolState(loading = true)
        viewModelScope.launch { _reputation.value = ToolState(result = online.appReputation(packageName)) }
    }

    private val _state = MutableStateFlow<AppDetailUiState>(AppDetailUiState.Loading)
    val state: StateFlow<AppDetailUiState> = _state.asStateFlow()

    /** Reloads every time the screen resumes, so changes made in Android Settings show up. */
    fun load(packageName: String) {
        viewModelScope.launch {
            _state.value = apps.report(packageName)?.let { AppDetailUiState.Loaded(it) } ?: AppDetailUiState.NotFound
        }
    }
}
