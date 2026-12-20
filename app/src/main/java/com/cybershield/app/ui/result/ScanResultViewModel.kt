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
import com.cybershield.app.data.online.OnlineProtectionRepository
import com.cybershield.domain.model.RiskAssessment
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.online.OnlineCheckOutcome
import javax.inject.Inject

private const val MAX_SMS_LINKS = 3

/** Online checks for the links in a fresh result. History entries are never re-checked online. */
sealed interface OnlineChecksUi {
    data object Hidden : OnlineChecksUi
    data object Off : OnlineChecksUi
    data object Running : OnlineChecksUi
    data class Done(val outcomes: List<OnlineCheckOutcome>, val combined: RiskAssessment) : OnlineChecksUi
}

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
    private val online: OnlineProtectionRepository,
) : ViewModel() {

    private val _online = MutableStateFlow<OnlineChecksUi>(OnlineChecksUi.Hidden)
    val onlineChecks: StateFlow<OnlineChecksUi> = _online.asStateFlow()

    private val _state = MutableStateFlow<ScanResultUiState>(ScanResultUiState.Loading)
    val state: StateFlow<ScanResultUiState> = _state.asStateFlow()

    private var loaded = false

    fun load(resultKey: String?, historyId: Long?) {
        if (loaded) return
        loaded = true
        val fresh = resultKey?.let(store::get)
        if (fresh != null) {
            _state.value = ScanResultUiState.Fresh(fresh)
            runOnlineChecks(fresh)
            return
        }
        viewModelScope.launch {
            val record = historyId?.let { history.get(it) }
            _state.value = if (record != null) ScanResultUiState.Stored(record) else ScanResultUiState.NotFound
        }
    }

    /** Re-runs online checks, e.g. after the user turned them on from this screen. */
    fun refreshOnline() {
        (_state.value as? ScanResultUiState.Fresh)?.let { runOnlineChecks(it.outcome) }
    }

    private fun runOnlineChecks(outcome: ScanOutcome) {
        val (type, offline, links) = when (outcome) {
            is ScanOutcome.Url -> Triple(ScanType.URL, outcome.result.assessment, listOf(outcome.result))
            is ScanOutcome.Qr -> Triple(ScanType.QR, outcome.result.assessment, listOfNotNull(outcome.result.urlResult))
            is ScanOutcome.Sms -> Triple(ScanType.SMS, outcome.result.assessment, outcome.result.detectedUrls.take(MAX_SMS_LINKS))
        }
        val webLinks = links.filter { it.url != null }
        if (webLinks.isEmpty()) {
            _online.value = OnlineChecksUi.Hidden
            return
        }
        viewModelScope.launch {
            if (!online.anyUrlCheckActive()) {
                _online.value = OnlineChecksUi.Off
                return@launch
            }
            _online.value = OnlineChecksUi.Running
            val outcomes = webLinks.flatMap { link ->
                val checks = online.checkUrl(link)
                if (webLinks.size > 1) checks.map { it.copy(summary = "${link.url?.unicodeHost}: ${it.summary}") } else checks
            }
            _online.value = OnlineChecksUi.Done(outcomes, online.combine(type, offline, outcomes))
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
