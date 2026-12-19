package com.cybershield.app

import android.app.Application
import com.cybershield.app.data.repository.ApplicationScope
import com.cybershield.app.data.repository.Clock
import com.cybershield.app.data.repository.SecurityRuleRepositoryImpl
import com.cybershield.domain.premium.PremiumFeature
import com.cybershield.domain.premium.PremiumFeatureGate
import com.cybershield.domain.repository.ScanHistoryRepository
import dagger.hilt.android.HiltAndroidApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit
import javax.inject.Inject

@HiltAndroidApp
class CyberShieldApp : Application() {

    @Inject lateinit var ruleRepository: SecurityRuleRepositoryImpl
    @Inject lateinit var historyRepository: ScanHistoryRepository
    @Inject lateinit var featureGate: PremiumFeatureGate
    @Inject lateinit var clock: Clock
    @Inject @ApplicationScope lateinit var appScope: CoroutineScope

    override fun onCreate() {
        super.onCreate()
        appScope.launch {
            // Seed detection rules and apply the history retention policy.
            ruleRepository.seedDefaults()
            val extended = featureGate.observe(PremiumFeature.EXTENDED_HISTORY).first()
            val days = if (extended) EXTENDED_RETENTION_DAYS else FREE_RETENTION_DAYS
            historyRepository.deleteOlderThan(clock.now() - TimeUnit.DAYS.toMillis(days))
        }
    }

    companion object {
        const val FREE_RETENTION_DAYS = 30L
        const val EXTENDED_RETENTION_DAYS = 365L
    }
}
