package com.cybershield.app.di

import com.cybershield.app.billing.MockSubscriptionRepository
import com.cybershield.domain.premium.DefaultEntitlementManager
import com.cybershield.domain.premium.EntitlementManager
import com.cybershield.domain.premium.PremiumFeatureGate
import com.cybershield.domain.premium.SubscriptionRepository
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

/**
 * The only place that chooses a billing backend. Swapping in Google Play Billing means changing this
 * module; the security engines and screens only see [SubscriptionRepository] and [PremiumFeatureGate].
 */
@Module
@InstallIn(SingletonComponent::class)
object BillingModule {

    @Provides @Singleton
    fun subscriptionRepository(mock: MockSubscriptionRepository): SubscriptionRepository = mock

    @Provides @Singleton
    fun entitlementManager(repository: SubscriptionRepository): EntitlementManager = DefaultEntitlementManager(repository)

    @Provides @Singleton
    fun premiumFeatureGate(manager: EntitlementManager): PremiumFeatureGate = PremiumFeatureGate(manager)
}
