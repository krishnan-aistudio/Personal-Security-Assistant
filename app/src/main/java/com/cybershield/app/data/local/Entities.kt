package com.cybershield.app.data.local

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * One completed scan. Raw input is never stored: [inputHash] is a keyed HMAC (Android Keystore)
 * and [resultSummary] is a redacted description.
 */
@Entity(
    tableName = "scan_history",
    indices = [
        Index(value = ["scanned_at"]),
        Index(value = ["scan_type", "scanned_at"]),
        Index(value = ["input_hash"]),
    ],
)
data class ScanHistoryEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "scan_type") val scanType: String,
    @ColumnInfo(name = "input_hash") val inputHash: String,
    @ColumnInfo(name = "risk_score") val riskScore: Int,
    @ColumnInfo(name = "risk_level") val riskLevel: String,
    @ColumnInfo(name = "result_summary") val resultSummary: String,
    @ColumnInfo(name = "scanned_at") val scannedAt: Long,
)

/** A reason that contributed to a scan's score. Deleted automatically with its scan. */
@Entity(
    tableName = "scan_findings",
    foreignKeys = [
        ForeignKey(
            entity = ScanHistoryEntity::class,
            parentColumns = ["id"],
            childColumns = ["scan_id"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
    indices = [Index(value = ["scan_id"]), Index(value = ["rule_code"])],
)
data class ScanFindingEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "scan_id") val scanId: Long,
    @ColumnInfo(name = "rule_code") val ruleCode: String,
    @ColumnInfo(name = "finding_title") val findingTitle: String,
    val description: String,
    val severity: String,
)

/** A configurable detection rule. Seeded from the defaults shipped with the app. */
@Entity(
    tableName = "security_rules",
    indices = [Index(value = ["rule_code"], unique = true), Index(value = ["category", "enabled"])],
)
data class SecurityRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    @ColumnInfo(name = "rule_code") val ruleCode: String,
    val category: String,
    val pattern: String,
    val severity: String,
    val enabled: Boolean = true,
)

data class ScanWithFindings(
    @androidx.room.Embedded val scan: ScanHistoryEntity,
    @androidx.room.Relation(parentColumn = "id", entityColumn = "scan_id")
    val findings: List<ScanFindingEntity>,
)
