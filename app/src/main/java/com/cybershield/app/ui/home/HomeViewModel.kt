package com.cybershield.app.ui.home

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.learn.LearnRepository
import com.cybershield.app.data.learn.SecurityTip
import com.cybershield.app.data.platform.DeviceSignalsProvider
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.data.repository.Clock
import com.cybershield.domain.engine.checkup.HabitSignals
import com.cybershield.domain.engine.checkup.SecurityCheckup
import com.cybershield.domain.engine.checkup.SecurityCheckupCalculator
import com.cybershield.domain.model.ScanRecord
import com.cybershield.domain.premium.EntitlementManager
import com.cybershield.domain.premium.SubscriptionRepository
import com.cybershield.domain.repository.ScanHistoryRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import java.util.concurrent.TimeUnit
import javax.inject.Inject

data class HomeUiState(
    val loading: Boolean = true,
    val checkup: SecurityCheckup? = null,
    val recentScans: List<ScanRecord> = emptyList(),
    val scansLast30Days: Int = 0,
    val tip: SecurityTip? = null,
    val isPremium: Boolean = false,
)

@HiltViewModel
class HomeViewModel @Inject constructor(
    history: ScanHistoryRepository,
    preferences: UserPreferencesRepository,
    subscriptions: SubscriptionRepository,
    private val entitlements: EntitlementManager,
    private val deviceSignals: DeviceSignalsProvider,
    private val calculator: SecurityCheckupCalculator,
    learn: LearnRepository,
    clock: Clock,
) : ViewModel() {

    private val device = MutableStateFlow(deviceSignals.read())
    private val now = clock.now()
    private val tip = learn.tipOfTheDay(TimeUnit.MILLISECONDS.toDays(now))

    val uiState: StateFlow<HomeUiState> = combine(
        device,
        preferences.preferences,
        history.observeRecent(RECENT_LIMIT),
        history.observeCountSince(now - TimeUnit.DAYS.toMillis(30)),
        subscriptions.status,
    ) { deviceSignals, prefs, recent, monthCount, status ->
        val habits = HabitSignals(
            scansLast30Days = monthCount,
            permissionsReviewedLast30Days = prefs.lastPermissionReviewAt >= now - TimeUnit.DAYS.toMillis(30),
            articlesRead = prefs.articlesRead.size,
        )
        HomeUiState(
            loading = false,
            checkup = calculator.calculate(deviceSignals, habits),
            recentScans = recent,
            scansLast30Days = monthCount,
            tip = tip,
            isPremium = entitlements.isPremium(status),
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), HomeUiState())

    /** Re-reads device settings, e.g. after the user returns from turning on a screen lock. */
    fun refreshDeviceSignals() {
        device.value = deviceSignals.read()
    }

    private companion object {
        const val RECENT_LIMIT = 5
    }
}
