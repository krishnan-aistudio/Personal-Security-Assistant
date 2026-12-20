package com.cybershield.app.ui.apkshield

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.apkshield.ApkInspector
import com.cybershield.app.apkshield.PendingApkHolder
import com.cybershield.domain.engine.apk.ApkScamAnalyzer
import com.cybershield.domain.engine.apk.ApkScanResult
import com.cybershield.domain.model.RiskLevel
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class ApkFileState(
    val result: ApkScanResult,
    val uri: Uri,
    val deletable: Boolean,
    val deleted: Boolean = false,
)

data class ApkShieldUiState(
    val checkingFile: Boolean = false,
    val file: ApkFileState? = null,
    val fileError: String? = null,
    val scanningApps: Boolean = true,
    val appsChecked: Int = 0,
    /** Installed apps with at least medium risk, riskiest first. */
    val flaggedApps: List<ApkScanResult> = emptyList(),
    val appsError: Boolean = false,
)

@HiltViewModel
class ApkShieldViewModel @Inject constructor(
    private val inspector: ApkInspector,
    private val analyzer: ApkScamAnalyzer,
    private val pendingApk: PendingApkHolder,
) : ViewModel() {

    private val _state = MutableStateFlow(ApkShieldUiState())
    val state: StateFlow<ApkShieldUiState> = _state.asStateFlow()

    init {
        // Files opened or shared from another app (for example a WhatsApp attachment) are checked straight away.
        viewModelScope.launch {
            pendingApk.pending.filterNotNull().collect { uri -> if (pendingApk.consume(uri)) checkFile(uri) }
        }
        scanInstalledApps()
    }

    fun checkFile(uri: Uri) {
        _state.update { it.copy(checkingFile = true, fileError = null, file = null) }
        viewModelScope.launch {
            runCatching { inspector.inspectFile(uri) }
                .onSuccess { inspection ->
                    val result = analyzer.analyze(inspection.facts)
                    _state.update { it.copy(checkingFile = false, file = ApkFileState(result, inspection.uri, inspection.deletable)) }
                }
                .onFailure { error ->
                    _state.update { it.copy(checkingFile = false, fileError = error.message ?: "The file couldn't be checked.") }
                }
        }
    }

    fun deleteFile() {
        val file = _state.value.file ?: return
        viewModelScope.launch {
            val deleted = inspector.deleteFile(file.uri)
            _state.update {
                it.copy(
                    file = it.file?.copy(deleted = deleted),
                    fileError = if (deleted) null else "CyberShield couldn't delete it. Delete the file from your file manager or chat.",
                )
            }
        }
    }

    fun dismissFile() = _state.update { it.copy(file = null, fileError = null) }

    fun scanInstalledApps() {
        _state.update { it.copy(scanningApps = true, appsError = false) }
        viewModelScope.launch {
            runCatching { inspector.installedApps() }
                .onSuccess { apps ->
                    val flagged = apps.map(analyzer::analyze)
                        .filter { it.assessment.level >= RiskLevel.MEDIUM }
                        .sortedByDescending { it.assessment.score }
                    _state.update { it.copy(scanningApps = false, appsChecked = apps.size, flaggedApps = flagged) }
                }
                .onFailure { _state.update { it.copy(scanningApps = false, appsError = true) } }
        }
    }
}
