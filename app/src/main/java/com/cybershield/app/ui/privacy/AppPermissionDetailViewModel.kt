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
import javax.inject.Inject

sealed interface AppDetailUiState {
    data object Loading : AppDetailUiState
    data class Loaded(val report: AppPermissionReport) : AppDetailUiState
    data object NotFound : AppDetailUiState
}

@HiltViewModel
class AppPermissionDetailViewModel @Inject constructor(
    private val apps: InstalledAppsRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<AppDetailUiState>(AppDetailUiState.Loading)
    val state: StateFlow<AppDetailUiState> = _state.asStateFlow()

    /** Reloads every time the screen resumes, so changes made in Android Settings show up. */
    fun load(packageName: String) {
        viewModelScope.launch {
            _state.value = apps.report(packageName)?.let { AppDetailUiState.Loaded(it) } ?: AppDetailUiState.NotFound
        }
    }
}
