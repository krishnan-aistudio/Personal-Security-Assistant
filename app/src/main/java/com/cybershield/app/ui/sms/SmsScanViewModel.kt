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
import com.cybershield.app.data.online.Availability
import com.cybershield.app.data.online.OnlineFeatureAccess
import com.cybershield.app.data.online.OnlineProtectionRepository
import com.cybershield.app.data.online.OnlineSettingsRepository
import com.cybershield.domain.online.AiVerdict
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject

data class SmsScanUiState(
    val message: String = "",
    val scanning: Boolean = false,
    val error: String? = null,
    val aiRunning: Boolean = false,
    val aiResult: OnlineResult<AiVerdict>? = null,
)

@HiltViewModel
class SmsScanViewModel @Inject constructor(
    private val scanSms: ScanSmsUseCase,
    private val store: ScanResultStore,
    sharedInput: SharedInputHolder,
    private val online: OnlineProtectionRepository,
    private val onlineSettings: OnlineSettingsRepository,
    access: OnlineFeatureAccess,
) : ViewModel() {

    val aiAvailability: StateFlow<Availability?> = access.observe().map { it[OnlineFeature.AI_ANALYSIS] }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    fun enableAi() = viewModelScope.launch { onlineSettings.setFeatureEnabled(OnlineFeature.AI_ANALYSIS, true) }

    /** Sends a redacted copy of the message for an AI opinion. Started only by the user. */
    fun analyzeWithAi() {
        val message = _state.value.message
        if (message.trim().length < MIN_LENGTH) {
            _state.update { it.copy(error = "Paste the full message first.") }
            return
        }
        if (_state.value.aiRunning) return
        _state.update { it.copy(aiRunning = true, aiResult = null, error = null) }
        viewModelScope.launch {
            val result = online.analyzeWithAi(message)
            _state.update { it.copy(aiRunning = false, aiResult = result) }
        }
    }

    private val _state = MutableStateFlow(SmsScanUiState(message = sharedInput.consume().orEmpty()))
    val state: StateFlow<SmsScanUiState> = _state.asStateFlow()

    private val _results = Channel<String>(Channel.BUFFERED)
    val results = _results.receiveAsFlow()

    fun onMessageChange(value: String) =
        _state.update { it.copy(message = value.take(RuleBasedSmsAnalyzer.MAX_LENGTH), error = null, aiResult = null) }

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
