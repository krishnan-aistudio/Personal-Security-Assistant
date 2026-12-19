package com.cybershield.app.ui.qr

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.ScanResultStore
import com.cybershield.domain.usecase.ScanQrUseCase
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

data class QrScanUiState(
    val processing: Boolean = false,
    val message: String? = null,
)

@HiltViewModel
class QrScanViewModel @Inject constructor(
    private val scanQr: ScanQrUseCase,
    private val store: ScanResultStore,
) : ViewModel() {

    private val _state = MutableStateFlow(QrScanUiState())
    val state: StateFlow<QrScanUiState> = _state.asStateFlow()

    private val _results = Channel<String>(Channel.BUFFERED)
    val results = _results.receiveAsFlow()

    /** Called once per detected code. Never opens the destination; it only analyses it. */
    fun onCodeDetected(rawValue: String) {
        if (_state.value.processing || rawValue.isBlank()) return
        _state.update { it.copy(processing = true, message = null) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.Default) { scanQr(rawValue) }
            _results.send(store.put(outcome))
            _state.update { QrScanUiState() }
        }
    }

    fun onImageHadNoCode() = _state.update { it.copy(message = "No QR code found in that image. Try a clearer screenshot.") }
    fun onScannerError() = _state.update { it.copy(message = "The QR scanner could not start. Please try again.") }
    fun clearMessage() = _state.update { it.copy(message = null) }
}
