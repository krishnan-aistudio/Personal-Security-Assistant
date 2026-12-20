package com.cybershield.app.ui.firewall

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.InstalledAppsRepository
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.shield.WebShieldMonitor
import com.cybershield.app.shield.WebShieldStatus
import com.cybershield.app.shield.WebShieldVpnService
import dagger.hilt.android.lifecycle.HiltViewModel
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

/** One row of the app firewall's list. */
data class FirewallApp(
    val packageName: String,
    val name: String,
    val isSystemApp: Boolean,
    /** False when the app never asked for internet access, so blocking it changes nothing. */
    val usesInternet: Boolean,
    val blocked: Boolean,
)

data class AppFirewallUiState(
    val loading: Boolean = true,
    val error: Boolean = false,
    val enabled: Boolean = false,
    val status: WebShieldStatus = WebShieldStatus(),
    val webShieldWanted: Boolean = false,
    val query: String = "",
    val showSystemApps: Boolean = false,
    val apps: List<FirewallApp> = emptyList(),
) {
    val blockedCount: Int get() = apps.count { it.blocked }

    /** Blocked apps first, then the rest alphabetically, filtered by the search box and system-app chip. */
    val visible: List<FirewallApp>
        get() = apps
            .filter { showSystemApps || !it.isSystemApp || it.blocked }
            .filter { query.isBlank() || it.name.contains(query.trim(), ignoreCase = true) || it.packageName.contains(query.trim(), ignoreCase = true) }
}

@HiltViewModel
class AppFirewallViewModel @Inject constructor(
    @ApplicationContext private val context: Context,
    private val apps: InstalledAppsRepository,
    private val preferences: UserPreferencesRepository,
    monitor: WebShieldMonitor,
) : ViewModel() {

    private data class Installed(val loading: Boolean = true, val error: Boolean = false, val apps: List<FirewallApp> = emptyList())
    private data class Filters(val query: String = "", val showSystemApps: Boolean = false)

    private val installed = MutableStateFlow(Installed())
    private val filters = MutableStateFlow(Filters())

    val state: StateFlow<AppFirewallUiState> = combine(installed, filters, preferences.preferences, monitor.status) { list, f, prefs, status ->
        AppFirewallUiState(
            loading = list.loading,
            error = list.error,
            enabled = prefs.firewallEnabled,
            status = status,
            webShieldWanted = prefs.webShieldWanted,
            query = f.query,
            showSystemApps = f.showSystemApps,
            apps = list.apps
                .map { it.copy(blocked = it.packageName in prefs.firewallBlockedApps) }
                .sortedWith(compareByDescending<FirewallApp> { it.blocked }.thenBy { it.name.lowercase() }),
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), AppFirewallUiState())

    init {
        refresh()
    }

    fun refresh() {
        installed.value = Installed(loading = true)
        viewModelScope.launch {
            installed.value = runCatching {
                apps.reports().map { report ->
                    FirewallApp(
                        packageName = report.app.packageName,
                        name = report.app.appName,
                        isSystemApp = report.app.isSystemApp,
                        usesInternet = INTERNET in report.app.requestedPermissions,
                        blocked = false,
                    )
                }
            }.fold(onSuccess = { Installed(loading = false, apps = it) }, onFailure = { Installed(loading = false, error = true) })
        }
    }

    fun onQueryChange(query: String) = filters.value.let { filters.value = it.copy(query = query) }
    fun setShowSystemApps(show: Boolean) = filters.value.let { filters.value = it.copy(showSystemApps = show) }

    /** Call only once Android's VPN consent is granted. */
    fun setEnabled(enabled: Boolean) = viewModelScope.launch {
        preferences.setFirewallEnabled(enabled)
        if (enabled) WebShieldVpnService.start(context)
    }

    /** Blocking needs the VPN consent first; unblocking never does. */
    fun setBlocked(packageName: String, blocked: Boolean) = viewModelScope.launch {
        preferences.setFirewallBlocked(packageName, blocked)
        if (blocked) WebShieldVpnService.start(context)
    }

    private companion object {
        const val INTERNET = "android.permission.INTERNET"
    }
}
