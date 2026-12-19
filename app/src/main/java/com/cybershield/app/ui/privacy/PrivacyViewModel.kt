package com.cybershield.app.ui.privacy

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.InstalledAppsRepository
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.data.repository.Clock
import com.cybershield.domain.engine.permission.AppPermissionReport
import com.cybershield.domain.engine.permission.PermissionGroup
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class PrivacyUiState(
    val loading: Boolean = true,
    val error: Boolean = false,
    val reports: List<AppPermissionReport> = emptyList(),
    val query: String = "",
    val groupFilter: PermissionGroup? = null,
    val includeSystemApps: Boolean = false,
) {
    val visible: List<AppPermissionReport>
        get() = reports.filter { report ->
            (includeSystemApps || !report.app.isSystemApp) &&
                (groupFilter == null || report.has(groupFilter)) &&
                (query.isBlank() || report.app.appName.contains(query, true) || report.app.packageName.contains(query, true))
        }

    fun countWith(group: PermissionGroup) =
        reports.count { (includeSystemApps || !it.app.isSystemApp) && it.has(group) }
}

@HiltViewModel
class PrivacyViewModel @Inject constructor(
    private val apps: InstalledAppsRepository,
    private val preferences: UserPreferencesRepository,
    private val clock: Clock,
) : ViewModel() {

    private val _state = MutableStateFlow(PrivacyUiState())
    val state: StateFlow<PrivacyUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        _state.update { it.copy(loading = true, error = false) }
        viewModelScope.launch {
            runCatching { apps.reports() }
                .onSuccess { reports ->
                    _state.update { it.copy(loading = false, reports = reports) }
                    preferences.markPermissionReview(clock.now())
                }
                .onFailure { _state.update { it.copy(loading = false, error = true) } }
        }
    }

    fun onQueryChange(query: String) = _state.update { it.copy(query = query) }
    fun onGroupFilter(group: PermissionGroup?) = _state.update { it.copy(groupFilter = if (it.groupFilter == group) null else group) }
    fun onIncludeSystemApps(include: Boolean) = _state.update { it.copy(includeSystemApps = include) }
}
