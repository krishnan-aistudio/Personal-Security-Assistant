package com.cybershield.app.ui.history

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.CyberShieldApp
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.premium.PremiumFeature
import com.cybershield.domain.premium.PremiumFeatureGate
import com.cybershield.domain.repository.ScanHistoryRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.inject.Inject

data class HistoryUiState(
    val loading: Boolean = true,
    val records: List<ScanRecord> = emptyList(),
    val filter: ScanType? = null,
    val historyEnabled: Boolean = true,
    val canExport: Boolean = false,
    val retentionDays: Long = CyberShieldApp.FREE_RETENTION_DAYS,
)

@HiltViewModel
class HistoryViewModel @Inject constructor(
    private val history: ScanHistoryRepository,
    preferences: UserPreferencesRepository,
    gate: PremiumFeatureGate,
) : ViewModel() {

    private val filter = MutableStateFlow<ScanType?>(null)

    val uiState: StateFlow<HistoryUiState> = combine(
        history.observeAll(),
        filter,
        preferences.preferences,
        gate.unlockedFeatures,
    ) { records, type, prefs, features ->
        HistoryUiState(
            loading = false,
            records = if (type == null) records else records.filter { it.scanType == type },
            filter = type,
            historyEnabled = prefs.saveHistory,
            canExport = PremiumFeature.HISTORY_EXPORT in features,
            retentionDays = if (PremiumFeature.EXTENDED_HISTORY in features) CyberShieldApp.EXTENDED_RETENTION_DAYS else CyberShieldApp.FREE_RETENTION_DAYS,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HistoryUiState())

    fun setFilter(type: ScanType?) {
        filter.value = type
    }

    fun delete(id: Long) = viewModelScope.launch { history.delete(id) }
    fun clearAll() = viewModelScope.launch { history.clear() }

    /** Builds a CSV of the visible, already redacted history. Raw inputs are never available to export. */
    fun exportCsv(): String {
        val format = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        return buildString {
            appendLine("scanned_at,type,risk_level,risk_score,summary")
            uiState.value.records.forEach { r ->
                append(format.format(Date(r.scannedAt))).append(',')
                append(r.scanType.name).append(',')
                append(r.riskLevel.name).append(',')
                append(r.riskScore).append(',')
                appendLine("\"" + r.resultSummary.replace("\"", "\"\"") + "\"")
            }
        }
    }
}
