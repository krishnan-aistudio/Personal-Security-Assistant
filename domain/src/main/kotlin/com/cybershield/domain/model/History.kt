package com.cybershield.domain.model

/** A stored scan. Contains no raw user input: only a keyed hash and a redacted summary. */
data class ScanRecord(
    val id: Long,
    val scanType: ScanType,
    val inputHash: String,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val resultSummary: String,
    val scannedAt: Long,
    val findings: List<Finding> = emptyList(),
)
