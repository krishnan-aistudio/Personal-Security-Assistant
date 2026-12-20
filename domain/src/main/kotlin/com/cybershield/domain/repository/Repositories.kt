package com.cybershield.domain.repository

import com.cybershield.domain.engine.sms.SmsDetectionRule
import com.cybershield.domain.model.RiskAssessment
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.model.ScanType
import kotlinx.coroutines.flow.Flow

/** Produces a keyed, non-reversible fingerprint of scanned input so raw content never needs storing. */
interface InputHasher {
    fun hash(input: String): String
}

interface ScanHistoryRepository {
    fun observeRecent(limit: Int): Flow<List<ScanRecord>>
    fun observeAll(): Flow<List<ScanRecord>>
    fun observeCountSince(sinceMillis: Long): Flow<Int>
    suspend fun get(id: Long): ScanRecord?
    /** Saves a scan if history is enabled. Returns the new id, or null when nothing was stored. */
    suspend fun save(type: ScanType, rawInput: String, summary: String, assessment: RiskAssessment): Long?
    suspend fun delete(id: Long)
    suspend fun clear()
    suspend fun deleteOlderThan(cutoffMillis: Long): Int
    /** Every stored record with its findings, for encrypted backup. */
    suspend fun exportAll(): List<ScanRecord>
    /** Restores records from a backup, skipping ones already present. Returns how many were added. */
    suspend fun importRecords(records: List<ScanRecord>): Int
}

interface SecurityRuleRepository {
    fun observeSmsRules(): Flow<List<SmsDetectionRule>>
    suspend fun enabledSmsRules(): List<SmsDetectionRule>
    suspend fun setEnabled(ruleCode: String, enabled: Boolean)
    suspend fun resetToDefaults()
}
