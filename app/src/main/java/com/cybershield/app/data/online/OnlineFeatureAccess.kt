package com.cybershield.app.data.online

import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.ServerCapabilities
import com.cybershield.domain.premium.PremiumFeature
import com.cybershield.domain.premium.PremiumFeatureGate
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import javax.inject.Inject
import javax.inject.Singleton

enum class Availability {
    /** On and ready. */
    ACTIVE,
    /** Ready, but the user has not turned it on. */
    OFF,
    /** Needs a CyberShield server, or a key on the server, that this build does not have. */
    NO_SERVER,
    /** Part of Premium. */
    NEEDS_PREMIUM,
}

/** Works out, for each online feature, whether it can run right now and why not. */
@Singleton
class OnlineFeatureAccess @Inject constructor(
    private val settings: OnlineSettingsRepository,
    private val backend: BackendClient,
    private val gate: PremiumFeatureGate,
) {
    /** Null until the server's /v1/health answer is known. */
    private fun capabilities(): Flow<ServerCapabilities?> = flow {
        emit(null)
        if (backend.isConfigured) emit(backend.capabilities())
    }

    fun observe(): Flow<Map<OnlineFeature, Availability>> =
        combine(settings.settings, capabilities(), gate.unlockedFeatures) { s, caps, premium ->
            OnlineFeature.entries.associateWith { feature ->
                val premiumFeature = premiumFeatureFor(feature)
                when {
                    premiumFeature != null && premiumFeature !in premium -> Availability.NEEDS_PREMIUM
                    feature.needsServer && !backend.isConfigured -> Availability.NO_SERVER
                    // Only trust a real answer: if the server is briefly unreachable, calls report that themselves.
                    feature.needsServer && caps != null && caps.reachable && !caps.supports(feature) -> Availability.NO_SERVER
                    s.isActive(feature) -> Availability.ACTIVE
                    else -> Availability.OFF
                }
            }
        }

    companion object {
        fun premiumFeatureFor(feature: OnlineFeature): PremiumFeature? = when (feature) {
            OnlineFeature.AI_ANALYSIS -> PremiumFeature.AI_ANALYSIS
            OnlineFeature.CLOUD_BACKUP -> PremiumFeature.CLOUD_BACKUP
            else -> null
        }
    }
}
