package com.cybershield.app.ui.premium

import android.app.Activity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.billing.MockSubscriptionRepository
import com.cybershield.domain.premium.EntitlementManager
import com.cybershield.domain.premium.PurchaseResult
import com.cybershield.domain.premium.SubscriptionPlan
import com.cybershield.domain.premium.SubscriptionRepository
import com.cybershield.domain.premium.SubscriptionStatus
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class PremiumUiState(
    val status: SubscriptionStatus = SubscriptionStatus.Unknown,
    val isPremium: Boolean = false,
    val plans: List<SubscriptionPlan> = emptyList(),
    val selectedPlanId: String? = null,
    val busy: Boolean = false,
    val message: String? = null,
    val isTestBilling: Boolean = false,
)

@HiltViewModel
class PremiumViewModel @Inject constructor(
    private val repository: SubscriptionRepository,
    private val entitlements: EntitlementManager,
) : ViewModel() {

    private val local = MutableStateFlow(PremiumUiState(isTestBilling = repository.isTestImplementation))

    val uiState: StateFlow<PremiumUiState> = combine(local, repository.status) { state, status ->
        state.copy(status = status, isPremium = entitlements.isPremium(status))
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), local.value)

    init {
        viewModelScope.launch {
            val plans = repository.availablePlans()
            local.update { it.copy(plans = plans, selectedPlanId = plans.lastOrNull()?.productId) }
        }
    }

    fun select(plan: SubscriptionPlan) = local.update { it.copy(selectedPlanId = plan.productId) }

    fun purchase(activity: Activity?) {
        val plan = local.value.plans.firstOrNull { it.productId == local.value.selectedPlanId } ?: return
        local.update { it.copy(busy = true, message = null) }
        viewModelScope.launch {
            val message = when (val result = repository.purchase(plan, activity)) {
                PurchaseResult.Success -> "Premium unlocked. Thank you!"
                PurchaseResult.Pending -> "Your purchase is pending. Premium unlocks once payment completes."
                PurchaseResult.Cancelled -> null
                is PurchaseResult.Failed -> result.message
            }
            local.update { it.copy(busy = false, message = message) }
        }
    }

    fun restore() {
        local.update { it.copy(busy = true, message = null) }
        viewModelScope.launch {
            val status = repository.restore()
            local.update {
                it.copy(busy = false, message = if (entitlements.isPremium(status)) "Subscription restored." else "No active subscription found.")
            }
        }
    }

    fun cancelTestSubscription() {
        val mock = repository as? MockSubscriptionRepository ?: return
        viewModelScope.launch {
            mock.cancelTestSubscription()
            local.update { it.copy(message = "Test subscription removed.") }
        }
    }
}
