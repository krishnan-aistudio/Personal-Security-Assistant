package com.cybershield.app.ui.result

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.ScanResultStore
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.repository.ScanHistoryRepository
import com.cybershield.domain.usecase.ScanOutcome
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject

sealed interface ScanResultUiState {
    data object Loading : ScanResultUiState
    data class Fresh(val outcome: ScanOutcome) : ScanResultUiState
    data class Stored(val record: ScanRecord) : ScanResultUiState
    data object NotFound : ScanResultUiState
}

@HiltViewModel
class ScanResultViewModel @Inject constructor(
    private val store: ScanResultStore,
    private val history: ScanHistoryRepository,
) : ViewModel() {

    private val _state = MutableStateFlow<ScanResultUiState>(ScanResultUiState.Loading)
    val state: StateFlow<ScanResultUiState> = _state.asStateFlow()

    private var loaded = false

    fun load(resultKey: String?, historyId: Long?) {
        if (loaded) return
        loaded = true
        val fresh = resultKey?.let(store::get)
        if (fresh != null) {
            _state.value = ScanResultUiState.Fresh(fresh)
            return
        }
        viewModelScope.launch {
            val record = historyId?.let { history.get(it) }
            _state.value = if (record != null) ScanResultUiState.Stored(record) else ScanResultUiState.NotFound
        }
    }

    fun deleteStored(onDone: () -> Unit) {
        val record = (_state.value as? ScanResultUiState.Stored)?.record ?: return
        viewModelScope.launch {
            history.delete(record.id)
            onDone()
        }
    }
}
