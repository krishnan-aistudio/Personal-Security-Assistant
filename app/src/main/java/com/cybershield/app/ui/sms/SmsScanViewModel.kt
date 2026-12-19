package com.cybershield.app.ui.sms

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.ScanResultStore
import com.cybershield.app.data.platform.SharedInputHolder
import com.cybershield.domain.engine.sms.RuleBasedSmsAnalyzer
import com.cybershield.domain.usecase.ScanSmsUseCase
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

data class SmsScanUiState(
    val message: String = "",
    val scanning: Boolean = false,
    val error: String? = null,
)

@HiltViewModel
class SmsScanViewModel @Inject constructor(
    private val scanSms: ScanSmsUseCase,
    private val store: ScanResultStore,
    sharedInput: SharedInputHolder,
) : ViewModel() {

    private val _state = MutableStateFlow(SmsScanUiState(message = sharedInput.consume().orEmpty()))
    val state: StateFlow<SmsScanUiState> = _state.asStateFlow()

    private val _results = Channel<String>(Channel.BUFFERED)
    val results = _results.receiveAsFlow()

    fun onMessageChange(value: String) =
        _state.update { it.copy(message = value.take(RuleBasedSmsAnalyzer.MAX_LENGTH), error = null) }

    fun scan() {
        val message = _state.value.message
        if (message.isBlank()) {
            _state.update { it.copy(error = "Paste the message you want to check.") }
            return
        }
        if (message.trim().length < MIN_LENGTH) {
            _state.update { it.copy(error = "That is too short to analyse. Paste the full message.") }
            return
        }
        if (_state.value.scanning) return
        _state.update { it.copy(scanning = true, error = null) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.Default) { scanSms(message) }
            // Clear the text from memory as soon as it has been analysed.
            _state.update { SmsScanUiState() }
            _results.send(store.put(outcome))
        }
    }

    private companion object {
        const val MIN_LENGTH = 8
    }
}
