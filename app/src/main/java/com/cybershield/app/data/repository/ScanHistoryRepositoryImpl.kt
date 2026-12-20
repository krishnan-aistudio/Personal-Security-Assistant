package com.cybershield.app.data.repository

import com.cybershield.app.data.local.ScanHistoryDao
import com.cybershield.app.data.local.ScanHistoryEntity
import com.cybershield.app.data.local.toEntity
import com.cybershield.app.data.local.toRecord
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.domain.model.RiskAssessment
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.repository.InputHasher
import com.cybershield.domain.repository.ScanHistoryRepository
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class ScanHistoryRepositoryImpl @Inject constructor(
    private val dao: ScanHistoryDao,
    private val hasher: InputHasher,
    private val preferences: UserPreferencesRepository,
    @IoDispatcher private val io: CoroutineDispatcher,
    private val clock: Clock,
) : ScanHistoryRepository {

    override fun observeRecent(limit: Int): Flow<List<ScanRecord>> =
        dao.observeRecent(limit).map { rows -> rows.map { it.toRecord() } }

    override fun observeAll(): Flow<List<ScanRecord>> =
        dao.observeAll().map { rows -> rows.map { it.toRecord() } }

    override fun observeCountSince(sinceMillis: Long): Flow<Int> = dao.observeCountSince(sinceMillis)

    override suspend fun get(id: Long): ScanRecord? = withContext(io) {
        dao.getWithFindings(id)?.let { it.scan.toRecord(it.findings) }
    }

    override suspend fun save(type: ScanType, rawInput: String, summary: String, assessment: RiskAssessment): Long? =
        withContext(io) {
            if (!preferences.current().saveHistory) return@withContext null
            val entity = ScanHistoryEntity(
                scanType = type.name,
                inputHash = hasher.hash(rawInput),
                riskScore = assessment.score,
                riskLevel = assessment.level.name,
                resultSummary = summary.take(MAX_SUMMARY),
                scannedAt = clock.now(),
            )
            dao.insertScanWithFindings(entity, assessment.findings.map { it.toEntity() })
        }

    override suspend fun delete(id: Long) = withContext(io) { dao.delete(id) }
    override suspend fun clear() = withContext(io) { dao.clear() }
    override suspend fun deleteOlderThan(cutoffMillis: Long): Int = withContext(io) { dao.deleteOlderThan(cutoffMillis) }

    override suspend fun exportAll(): List<ScanRecord> = withContext(io) {
        dao.allWithFindings().map { it.scan.toRecord(it.findings) }
    }

    override suspend fun importRecords(records: List<ScanRecord>): Int = withContext(io) {
        var added = 0
        for (record in records) {
            if (dao.countMatching(record.inputHash, record.scannedAt) > 0) continue
            val entity = ScanHistoryEntity(
                scanType = record.scanType.name,
                inputHash = record.inputHash,
                riskScore = record.riskScore.coerceIn(0, 100),
                riskLevel = record.riskLevel.name,
                resultSummary = record.resultSummary.take(MAX_SUMMARY),
                scannedAt = record.scannedAt,
            )
            dao.insertScanWithFindings(entity, record.findings.map { it.toEntity() })
            added++
        }
        added
    }

    private companion object {
        const val MAX_SUMMARY = 300
    }
}
