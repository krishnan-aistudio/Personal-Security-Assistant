package com.cybershield.app.ui.url

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.ScanResultStore
import com.cybershield.app.data.platform.SharedInputHolder
import com.cybershield.domain.engine.url.UrlParser
import com.cybershield.domain.usecase.ScanUrlUseCase
import com.cybershield.domain.util.extractUrls
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

data class UrlScanUiState(
    val input: String = "",
    val scanning: Boolean = false,
    val error: String? = null,
)

@HiltViewModel
class UrlScanViewModel @Inject constructor(
    private val scanUrl: ScanUrlUseCase,
    private val store: ScanResultStore,
    sharedInput: SharedInputHolder,
) : ViewModel() {

    private val _state = MutableStateFlow(UrlScanUiState())
    val state: StateFlow<UrlScanUiState> = _state.asStateFlow()

    private val _results = Channel<String>(Channel.BUFFERED)
    /** Emits the in-memory key of each completed result. */
    val results = _results.receiveAsFlow()

    init {
        sharedInput.consume()?.let { shared ->
            // Shared text may include a message around the link; keep the first link if there is one.
            val candidate = extractUrls(shared).firstOrNull() ?: shared.trim()
            _state.update { it.copy(input = candidate) }
        }
    }

    fun onInputChange(value: String) = _state.update { it.copy(input = value.take(UrlParser.MAX_LENGTH), error = null) }

    fun scan() {
        val input = _state.value.input.trim()
        if (input.isEmpty()) {
            _state.update { it.copy(error = "Paste or type a link to check.") }
            return
        }
        if (_state.value.scanning) return
        _state.update { it.copy(scanning = true, error = null) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.Default) { scanUrl(input) }
            if (outcome.result.url == null && outcome.result.assessment.findings.all { it.severity.points == 0 }) {
                _state.update {
                    it.copy(scanning = false, error = outcome.result.assessment.findings.firstOrNull()?.description ?: "That is not a valid link.")
                }
            } else {
                _state.update { it.copy(scanning = false) }
                _results.send(store.put(outcome))
            }
        }
    }
}
