package com.cybershield.app.billing

import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.data.repository.ApplicationScope
import com.cybershield.app.data.repository.Clock
import com.cybershield.domain.premium.PurchaseResult
import com.cybershield.domain.premium.SubscriptionPlan
import com.cybershield.domain.premium.SubscriptionRepository
import com.cybershield.domain.premium.SubscriptionStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Development billing backend. Purchases are simulated locally and stored in DataStore, so the premium
 * flow can be exercised end to end without a Play Console product. No money is ever charged.
 */
@Singleton
class MockSubscriptionRepository @Inject constructor(
    private val preferences: UserPreferencesRepository,
    private val clock: Clock,
    @ApplicationScope scope: CoroutineScope,
) : SubscriptionRepository {

    override val isTestImplementation: Boolean = true

    override val status: StateFlow<SubscriptionStatus> = preferences.preferences
        .map { prefs ->
            val product = prefs.mockSubscriptionProductId
            when {
                product == null -> SubscriptionStatus.Free
                prefs.mockSubscriptionExpiresAt <= clock.now() -> SubscriptionStatus.Free
                else -> SubscriptionStatus.Active(product, prefs.mockSubscriptionExpiresAt, autoRenewing = false)
            }
        }
        .stateIn(scope, SharingStarted.Eagerly, SubscriptionStatus.Unknown)

    override suspend fun availablePlans(): List<SubscriptionPlan> = PLANS

    override suspend fun purchase(plan: SubscriptionPlan, activityHandle: Any?): PurchaseResult {
        delay(SIMULATED_LATENCY_MS)
        val duration = if (plan.productId == YEARLY) TimeUnit.DAYS.toMillis(365) else TimeUnit.DAYS.toMillis(30)
        preferences.setMockSubscription(plan.productId, clock.now() + duration)
        return PurchaseResult.Success
    }

    override suspend fun restore(): SubscriptionStatus {
        delay(SIMULATED_LATENCY_MS)
        return status.value
    }

    /** Lets testers return to the free tier from the Premium screen. */
    suspend fun cancelTestSubscription() = preferences.setMockSubscription(null, 0L)

    companion object {
        const val MONTHLY = "cybershield_premium_monthly"
        const val YEARLY = "cybershield_premium_yearly"
        private const val SIMULATED_LATENCY_MS = 600L

        val PLANS = listOf(
            SubscriptionPlan(MONTHLY, "Monthly", "₹99", "per month"),
            SubscriptionPlan(YEARLY, "Yearly", "₹799", "per year"),
        )
    }
}
