package com.cybershield.app.data.online

import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.data.repository.Clock
import com.cybershield.app.ui.theme.ThemeMode
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity
import com.cybershield.domain.online.BackupCrypto
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineResult
import com.cybershield.domain.repository.ScanHistoryRepository
import kotlinx.serialization.Serializable
import javax.inject.Inject
import javax.inject.Singleton

data class BackupResult(val recoveryCode: String, val records: Int, val at: Long)
data class RestoreResult(val restoredRecords: Int)

/**
 * End-to-end encrypted backup of redacted scan history and settings. The recovery code is the only
 * key; without it neither the server operator nor anyone else can read or restore the backup.
 */
@Singleton
class BackupManager @Inject constructor(
    private val backend: BackendClient,
    private val history: ScanHistoryRepository,
    private val preferences: UserPreferencesRepository,
    private val online: OnlineSettingsRepository,
    private val clock: Clock,
) {
    suspend fun backUp(): OnlineResult<BackupResult> {
        if (!online.isActive(OnlineFeature.CLOUD_BACKUP)) return OnlineResult.Disabled
        if (!backend.isConfigured) return OnlineResult.NotConfigured
        val code = online.current().backupCode ?: BackupCrypto.newRecoveryCode()
        val keys = BackupCrypto.deriveKeys(code)
        val records = history.exportAll()
        val prefs = preferences.current()
        val onlinePrefs = online.current()
        val payload = BackupPayload(
            createdAt = clock.now(),
            themeMode = prefs.themeMode.name,
            saveHistory = prefs.saveHistory,
            onlineFeatures = onlinePrefs.settings.enabledFeatures.map { it.name },
            alertRegion = onlinePrefs.alertRegion,
            history = records.map { it.toDto() },
        )
        val ciphertext = BackupCrypto.encrypt(BackendClient.json.encodeToString(BackupPayload.serializer(), payload).toByteArray(), keys.encryptionKey)
        val result = backend.put<BackupUpload, BackupUploadResponse>("/v1/backup/${keys.backupId}", BackupUpload(ciphertext), auth(keys.accessToken))
        return when (result) {
            is OnlineResult.Success -> {
                online.setBackupCode(code)
                online.setLastBackupAt(clock.now())
                OnlineResult.Success(BackupResult(code, records.size, clock.now()))
            }
            is OnlineResult.Failure -> OnlineResult.Failure(result.message)
            OnlineResult.RateLimited -> OnlineResult.RateLimited
            OnlineResult.Disabled -> OnlineResult.Disabled
            OnlineResult.NotConfigured -> OnlineResult.NotConfigured
        }
    }

    suspend fun restore(recoveryCode: String): OnlineResult<RestoreResult> {
        if (!backend.isConfigured) return OnlineResult.NotConfigured
        val code = BackupCrypto.normalizeCode(recoveryCode) ?: return OnlineResult.Failure("That recovery code is not valid. It has 32 letters and numbers.")
        val keys = BackupCrypto.deriveKeys(code)
        return when (val download = backend.get<BackupDownload>("/v1/backup/${keys.backupId}", auth(keys.accessToken))) {
            is OnlineResult.Success -> {
                val payload = runCatching {
                    val plain = BackupCrypto.decrypt(download.value.ciphertext, keys.encryptionKey)
                    BackendClient.json.decodeFromString(BackupPayload.serializer(), String(plain))
                }.getOrElse { return OnlineResult.Failure("The backup could not be decrypted with this code.") }
                val added = history.importRecords(payload.history.mapNotNull { it.toRecord() })
                runCatching { ThemeMode.valueOf(payload.themeMode) }.getOrNull()?.let { preferences.setThemeMode(it) }
                preferences.setSaveHistory(payload.saveHistory)
                payload.onlineFeatures.mapNotNull { name -> OnlineFeature.entries.firstOrNull { it.name == name } }
                    .forEach { online.setFeatureEnabled(it, true) }
                online.setAlertRegion(payload.alertRegion)
                online.setBackupCode(code)
                OnlineResult.Success(RestoreResult(added))
            }
            is OnlineResult.Failure -> OnlineResult.Failure(if (download.message == "Not found.") "No backup was found for this recovery code." else download.message)
            OnlineResult.RateLimited -> OnlineResult.RateLimited
            OnlineResult.Disabled -> OnlineResult.Disabled
            OnlineResult.NotConfigured -> OnlineResult.NotConfigured
        }
    }

    suspend fun deleteBackup(): OnlineResult<Unit> {
        val code = online.current().backupCode ?: return OnlineResult.Success(Unit)
        val keys = BackupCrypto.deriveKeys(code)
        val result = backend.delete<BackupDeleteResponse>("/v1/backup/${keys.backupId}", auth(keys.accessToken))
        if (result is OnlineResult.Success) {
            online.setBackupCode(null)
            online.setLastBackupAt(0)
            return OnlineResult.Success(Unit)
        }
        return (result as? OnlineResult.Failure) ?: OnlineResult.Failure("The backup could not be deleted.")
    }

    private fun auth(token: String) = mapOf("Authorization" to "Bearer $token")
}

@Serializable
private data class BackupPayload(
    val version: Int = 1,
    val createdAt: Long,
    val themeMode: String,
    val saveHistory: Boolean,
    val onlineFeatures: List<String>,
    val alertRegion: String,
    val history: List<RecordDto>,
)

@Serializable
private data class RecordDto(
    val type: String,
    val inputHash: String,
    val score: Int,
    val level: String,
    val summary: String,
    val scannedAt: Long,
    val findings: List<FindingDto>,
)

@Serializable
private data class FindingDto(val code: String, val title: String, val description: String, val severity: String)

private fun ScanRecord.toDto() = RecordDto(
    type = scanType.name,
    inputHash = inputHash,
    score = riskScore,
    level = riskLevel.name,
    summary = resultSummary,
    scannedAt = scannedAt,
    findings = findings.map { FindingDto(it.ruleCode, it.title, it.description, it.severity.name) },
)

private fun RecordDto.toRecord(): ScanRecord? {
    val type = runCatching { ScanType.valueOf(type) }.getOrNull() ?: return null
    return ScanRecord(
        id = 0,
        scanType = type,
        inputHash = inputHash,
        riskScore = score,
        riskLevel = runCatching { RiskLevel.valueOf(level) }.getOrDefault(RiskLevel.fromScore(score)),
        resultSummary = summary,
        scannedAt = scannedAt,
        findings = findings.map { Finding(it.code, it.title, it.description, Severity.fromName(it.severity)) },
    )
}
