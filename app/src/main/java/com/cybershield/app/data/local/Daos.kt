package com.cybershield.app.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanHistoryDao {

    @Insert
    suspend fun insertScan(scan: ScanHistoryEntity): Long

    @Insert
    suspend fun insertFindings(findings: List<ScanFindingEntity>)

    @Transaction
    suspend fun insertScanWithFindings(scan: ScanHistoryEntity, findings: List<ScanFindingEntity>): Long {
        val id = insertScan(scan)
        insertFindings(findings.map { it.copy(scanId = id) })
        return id
    }

    @Query("SELECT * FROM scan_history ORDER BY scanned_at DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<ScanHistoryEntity>>

    @Query("SELECT * FROM scan_history ORDER BY scanned_at DESC")
    fun observeAll(): Flow<List<ScanHistoryEntity>>

    @Query("SELECT COUNT(*) FROM scan_history WHERE scanned_at >= :since")
    fun observeCountSince(since: Long): Flow<Int>

    @Transaction
    @Query("SELECT * FROM scan_history WHERE id = :id")
    suspend fun getWithFindings(id: Long): ScanWithFindings?

    @Transaction
    @Query("SELECT * FROM scan_history ORDER BY scanned_at DESC")
    suspend fun allWithFindings(): List<ScanWithFindings>

    @Query("SELECT COUNT(*) FROM scan_history WHERE input_hash = :inputHash AND scanned_at = :scannedAt")
    suspend fun countMatching(inputHash: String, scannedAt: Long): Int

    @Query("SELECT * FROM scan_findings WHERE scan_id = :scanId")
    suspend fun findingsFor(scanId: Long): List<ScanFindingEntity>

    @Query("DELETE FROM scan_history WHERE id = :id")
    suspend fun delete(id: Long)

    @Query("DELETE FROM scan_history")
    suspend fun clear()

    @Query("DELETE FROM scan_history WHERE scanned_at < :cutoff")
    suspend fun deleteOlderThan(cutoff: Long): Int
}

@Dao
interface SecurityRuleDao {

    @Query("SELECT * FROM security_rules ORDER BY category, rule_code")
    fun observeAll(): Flow<List<SecurityRuleEntity>>

    @Query("SELECT * FROM security_rules WHERE enabled = 1")
    suspend fun enabled(): List<SecurityRuleEntity>

    @Query("SELECT COUNT(*) FROM security_rules")
    suspend fun count(): Int

    /** Adds rules that do not exist yet; existing rows (and the user's on/off choices) are kept. */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertMissing(rules: List<SecurityRuleEntity>)

    @Query("UPDATE security_rules SET enabled = :enabled WHERE rule_code = :ruleCode")
    suspend fun setEnabled(ruleCode: String, enabled: Boolean)

    @Query("DELETE FROM security_rules")
    suspend fun deleteAll()

    @Transaction
    suspend fun replaceAll(rules: List<SecurityRuleEntity>) {
        deleteAll()
        insertMissing(rules)
    }
}
