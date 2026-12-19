package com.cybershield.app.data.local

import com.cybershield.domain.engine.sms.SmsDetectionRule
import com.cybershield.domain.engine.sms.SmsRuleCategory
import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.model.ScanType
import com.cybershield.domain.model.Severity

fun ScanHistoryEntity.toRecord(findings: List<ScanFindingEntity> = emptyList()) = ScanRecord(
    id = id,
    scanType = runCatching { ScanType.valueOf(scanType) }.getOrDefault(ScanType.URL),
    inputHash = inputHash,
    riskScore = riskScore,
    riskLevel = runCatching { RiskLevel.valueOf(riskLevel) }.getOrDefault(RiskLevel.fromScore(riskScore)),
    resultSummary = resultSummary,
    scannedAt = scannedAt,
    findings = findings.map { it.toFinding() },
)

fun ScanFindingEntity.toFinding() = Finding(
    ruleCode = ruleCode,
    title = findingTitle,
    description = description,
    severity = Severity.fromName(severity),
)

/** Evidence is intentionally not persisted: it can contain fragments of the scanned message. */
fun Finding.toEntity(scanId: Long = 0) = ScanFindingEntity(
    scanId = scanId,
    ruleCode = ruleCode,
    findingTitle = title,
    description = description,
    severity = severity.name,
)

fun SecurityRuleEntity.toRule(): SmsDetectionRule? {
    val category = runCatching { SmsRuleCategory.valueOf(category) }.getOrNull() ?: return null
    return SmsDetectionRule(ruleCode, category, pattern, Severity.fromName(severity), enabled)
}

fun SmsDetectionRule.toEntity() = SecurityRuleEntity(
    ruleCode = ruleCode,
    category = category.name,
    pattern = pattern,
    severity = severity.name,
    enabled = enabled,
)
