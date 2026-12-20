package com.cybershield.domain.premium

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map

/** Features that may be unlocked by a subscription. Core protection features are never gated. */
enum class PremiumFeature(val title: String, val description: String) {
    EXTENDED_HISTORY("1-year scan history", "Keep scan history for 365 days instead of 30."),
    HISTORY_EXPORT("Export history", "Export your redacted scan history as a CSV file."),
    CUSTOM_RULE_TUNING("Rule tuning", "Switch individual SMS detection rules on or off."),
    AI_ANALYSIS("AI message analysis", "Get a deeper, AI-powered explanation of a suspicious message."),
    CLOUD_BACKUP("Encrypted cloud backup", "Back up and restore your history and settings with end-to-end encryption."),
}

data class SubscriptionPlan(
    val productId: String,
    val title: String,
    val formattedPrice: String,
    val billingPeriod: String,
)

sealed interface SubscriptionStatus {
    data object Unknown : SubscriptionStatus
    data object Free : SubscriptionStatus
    data class Active(val productId: String, val expiresAtMillis: Long?, val autoRenewing: Boolean) : SubscriptionStatus
    data class Pending(val productId: String) : SubscriptionStatus
    data class Error(val message: String) : SubscriptionStatus
}

sealed interface PurchaseResult {
    data object Success : PurchaseResult
    data object Pending : PurchaseResult
    data object Cancelled : PurchaseResult
    data class Failed(val message: String) : PurchaseResult
}

/**
 * Billing abstraction. Google Play Billing lives behind this interface, so security engines and screens
 * never depend on a billing SDK.
 */
interface SubscriptionRepository {
    val status: StateFlow<SubscriptionStatus>
    suspend fun availablePlans(): List<SubscriptionPlan>
    /** [activityHandle] is an opaque platform object (an Activity on Android). */
    suspend fun purchase(plan: SubscriptionPlan, activityHandle: Any?): PurchaseResult
    suspend fun restore(): SubscriptionStatus
    val isTestImplementation: Boolean
}

/** Decides which features the current subscription unlocks. */
interface EntitlementManager {
    val entitlements: Flow<Set<PremiumFeature>>
    fun isPremium(status: SubscriptionStatus): Boolean
}

class DefaultEntitlementManager(
    repository: SubscriptionRepository,
    private val clock: () -> Long = System::currentTimeMillis,
) : EntitlementManager {

    override val entitlements: Flow<Set<PremiumFeature>> =
        repository.status.map(::featuresFor).distinctUntilChanged()

    override fun isPremium(status: SubscriptionStatus): Boolean = when (status) {
        is SubscriptionStatus.Active -> status.expiresAtMillis == null || status.expiresAtMillis > clock()
        else -> false
    }

    fun featuresFor(status: SubscriptionStatus): Set<PremiumFeature> =
        if (isPremium(status)) PremiumFeature.entries.toSet() else emptySet()
}

/** The single place UI and use cases ask "is this feature available?". */
class PremiumFeatureGate(private val entitlementManager: EntitlementManager) {
    fun observe(feature: PremiumFeature): Flow<Boolean> =
        entitlementManager.entitlements.map { feature in it }.distinctUntilChanged()

    val unlockedFeatures: Flow<Set<PremiumFeature>> get() = entitlementManager.entitlements
}
