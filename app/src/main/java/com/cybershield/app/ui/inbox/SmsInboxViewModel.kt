package com.cybershield.app.ui.inbox

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.ScanResultStore
import com.cybershield.app.data.sms.SmsInboxReader
import com.cybershield.domain.engine.sms.CategorizedSms
import com.cybershield.domain.engine.sms.SmsCategorizer
import com.cybershield.domain.engine.sms.SmsCategory
import com.cybershield.domain.repository.SecurityRuleRepository
import com.cybershield.domain.usecase.ScanOutcome
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

data class SmsInboxUiState(
    val hasPermission: Boolean = false,
    /** The user denied READ_SMS at least once in this session. */
    val permissionDenied: Boolean = false,
    val loading: Boolean = false,
    val error: Boolean = false,
    val messages: List<CategorizedSms> = emptyList(),
    /** null shows every category. */
    val filter: SmsCategory? = null,
) {
    val counts: Map<SmsCategory, Int> = messages.groupingBy { it.category }.eachCount()
    val visible: List<CategorizedSms> = if (filter == null) messages else messages.filter { it.category == filter }
    val loaded: Boolean get() = hasPermission && !loading && !error
}

/** Reads the SMS inbox on request and sorts it with the offline engines. Nothing is saved. */
@HiltViewModel
class SmsInboxViewModel @Inject constructor(
    private val reader: SmsInboxReader,
    private val categorizer: SmsCategorizer,
    private val rules: SecurityRuleRepository,
    private val store: ScanResultStore,
) : ViewModel() {

    private val _state = MutableStateFlow(SmsInboxUiState(hasPermission = reader.hasPermission()))
    val state: StateFlow<SmsInboxUiState> = _state.asStateFlow()

    init {
        if (_state.value.hasPermission) refresh()
    }

    fun onPermissionResult(granted: Boolean) {
        _state.update { it.copy(hasPermission = granted, permissionDenied = !granted) }
        if (granted) refresh()
    }

    /** Called when the screen resumes, for example after the user granted the permission in Settings. */
    fun onResume() {
        val granted = reader.hasPermission()
        val wasGranted = _state.value.hasPermission
        _state.update { it.copy(hasPermission = granted) }
        if (granted && !wasGranted) refresh()
        if (!granted) _state.update { it.copy(messages = emptyList()) }
    }

    fun refresh() {
        if (_state.value.loading) return
        _state.update { it.copy(loading = true, error = false) }
        viewModelScope.launch {
            runCatching {
                val enabledRules = rules.enabledSmsRules()
                val messages = reader.readInbox()
                withContext(Dispatchers.Default) { categorizer.categorizeAll(messages, enabledRules) }
            }.onSuccess { sorted ->
                _state.update { it.copy(loading = false, messages = sorted) }
            }.onFailure {
                _state.update { it.copy(loading = false, error = true) }
            }
        }
    }

    fun setFilter(category: SmsCategory?) = _state.update { it.copy(filter = category) }

    /** Hands one message's full scam check to the result screen, in memory only (not saved to history). */
    fun openDetails(item: CategorizedSms): String = store.put(ScanOutcome.Sms(item.scan, historyId = null))

    override fun onCleared() {
        // Drop message text from memory when the screen goes away.
        _state.update { SmsInboxUiState() }
    }
}
