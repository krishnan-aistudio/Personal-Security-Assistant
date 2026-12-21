package com.cybershield.app.ui.webshield

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.shield.AssetTrackerBlocklist
import com.cybershield.app.shield.WebShieldMonitor
import com.cybershield.app.shield.WebShieldStatus
import com.cybershield.app.shield.WebShieldVpnService
import com.cybershield.domain.engine.dns.DnsFilter
import com.cybershield.domain.engine.url.DomainBlocklist
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

data class WebShieldUiState(
    val status: WebShieldStatus = WebShieldStatus(),
    /** The user's switch. The shield can be wanted but paused while the app firewall is using the VPN. */
    val wanted: Boolean = false,
    val blockScams: Boolean = true,
    val blockTrackers: Boolean = true,
    val allowed: List<String> = emptyList(),
    val blocked: List<String> = emptyList(),
    val trackerRules: Int = 0,
    val scamRules: Int = 0,
)

@HiltViewModel
class WebShieldViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    monitor: WebShieldMonitor,
    private val preferences: UserPreferencesRepository,
    private val trackers: AssetTrackerBlocklist,
    private val scams: DomainBlocklist,
) : ViewModel() {

    private val ruleCounts = MutableStateFlow(0 to 0)

    val state: StateFlow<WebShieldUiState> = combine(monitor.status, preferences.preferences, ruleCounts) { status, prefs, counts ->
        WebShieldUiState(
            status = status,
            wanted = prefs.webShieldWanted,
            blockScams = prefs.webShieldBlockScams,
            blockTrackers = prefs.webShieldBlockTrackers,
            allowed = prefs.webShieldAllowed.sorted(),
            blocked = prefs.webShieldBlocked.sorted(),
            trackerRules = counts.first,
            scamRules = counts.second,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), WebShieldUiState())

    init {
        viewModelScope.launch {
            ruleCounts.value = withContext(Dispatchers.IO) { trackers.size to scams.size }
        }
    }

    /** Call once Android's VPN consent is granted. */
    fun turnOn() = viewModelScope.launch {
        preferences.setWebShieldWanted(true)
        WebShieldVpnService.start(context)
    }

    /** The VPN service follows the setting: it stops, or keeps running the app firewall if that's on. */
    fun turnOff() = viewModelScope.launch { preferences.setWebShieldWanted(false) }

    fun setBlockScams(enabled: Boolean) = viewModelScope.launch { preferences.setWebShieldBlockScams(enabled) }
    fun setBlockTrackers(enabled: Boolean) = viewModelScope.launch { preferences.setWebShieldBlockTrackers(enabled) }
    fun allow(domain: String) = viewModelScope.launch { preferences.setWebShieldAllowed(domain, true) }
    fun removeAllowed(domain: String) = viewModelScope.launch { preferences.setWebShieldAllowed(domain, false) }
    fun removeBlocked(domain: String) = viewModelScope.launch { preferences.setWebShieldBlocked(domain, false) }

    /** Adds a domain the user typed to the block list. Returns false when it isn't a valid domain. */
    fun block(input: String): Boolean {
        val domain = DnsFilter.normalizeUserDomain(input) ?: return false
        viewModelScope.launch { preferences.setWebShieldBlocked(domain, true) }
        return true
    }
}
