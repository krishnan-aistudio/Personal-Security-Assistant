package com.cybershield.app.data.repository

import com.cybershield.app.data.local.SecurityRuleDao
import com.cybershield.app.data.local.toEntity
import com.cybershield.app.data.local.toRule
import com.cybershield.domain.engine.sms.DefaultSmsRules
import com.cybershield.domain.engine.sms.SmsDetectionRule
import com.cybershield.domain.repository.SecurityRuleRepository
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SecurityRuleRepositoryImpl @Inject constructor(
    private val dao: SecurityRuleDao,
    @IoDispatcher private val io: CoroutineDispatcher,
) : SecurityRuleRepository {

    /** Adds any rules shipped in a newer app version without touching the user's choices. */
    suspend fun seedDefaults() = withContext(io) {
        dao.insertMissing(DefaultSmsRules.rules.map { it.toEntity() })
    }

    override fun observeSmsRules(): Flow<List<SmsDetectionRule>> =
        dao.observeAll().map { rows -> rows.mapNotNull { it.toRule() } }

    override suspend fun enabledSmsRules(): List<SmsDetectionRule> = withContext(io) {
        if (dao.count() == 0) seedDefaults()
        dao.enabled().mapNotNull { it.toRule() }
    }

    override suspend fun setEnabled(ruleCode: String, enabled: Boolean) = withContext(io) {
        dao.setEnabled(ruleCode, enabled)
    }

    override suspend fun resetToDefaults() = withContext(io) {
        dao.replaceAll(DefaultSmsRules.rules.map { it.toEntity() })
    }
}
