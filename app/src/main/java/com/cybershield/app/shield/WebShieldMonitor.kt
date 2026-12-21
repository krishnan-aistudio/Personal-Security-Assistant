package com.cybershield.app.shield

import com.cybershield.domain.engine.dns.BlockCategory
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import javax.inject.Inject
import javax.inject.Singleton

data class BlockedQuery(val domain: String, val category: BlockCategory, val matchedRule: String, val at: Long)

/** What CyberShield's local VPN is currently doing. */
enum class ShieldMode { OFF, WEB_SHIELD, FIREWALL }

data class WebShieldStatus(
    /** True while the VPN is up, in either mode. */
    val running: Boolean = false,
    val mode: ShieldMode = ShieldMode.OFF,
    /** App firewall: how many apps are cut off, and how many of their packets were dropped. */
    val firewallApps: Int = 0,
    val firewallDropped: Long = 0L,
    val startedAt: Long = 0L,
    val queries: Long = 0L,
    val blocked: Long = 0L,
    /** Most recent blocked names first. Kept in memory only and cleared when the shield stops. */
    val recentBlocked: List<BlockedQuery> = emptyList(),
    /** True when Android's Private DNS is set to a specific provider, which bypasses the shield. */
    val privateDnsBypass: Boolean = false,
    val error: String? = null,
)

/**
 * Live status of the web shield, shared between the VPN service and the UI. Nothing here is written
 * to disk: the list of blocked names exists only while the shield runs, so browsing activity is never stored.
 */
@Singleton
class WebShieldMonitor @Inject constructor() {
    private val _status = MutableStateFlow(WebShieldStatus())
    val status: StateFlow<WebShieldStatus> = _status.asStateFlow()

    fun started(now: Long, mode: ShieldMode = ShieldMode.WEB_SHIELD, firewallApps: Int = 0) = _status.update {
        WebShieldStatus(running = true, mode = mode, firewallApps = firewallApps, startedAt = now, privateDnsBypass = it.privateDnsBypass)
    }
    fun stopped(error: String? = null) = _status.update {
        it.copy(running = false, mode = ShieldMode.OFF, firewallApps = 0, recentBlocked = emptyList(), error = error)
    }
    fun dropped(count: Long) = _status.update { it.copy(firewallDropped = it.firewallDropped + count) }
    fun queried() = _status.update { it.copy(queries = it.queries + 1) }
    fun privateDnsBypass(active: Boolean) = _status.update { it.copy(privateDnsBypass = active) }

    fun blocked(query: BlockedQuery) = _status.update { s ->
        val recent = (listOf(query) + s.recentBlocked.filterNot { it.domain == query.domain }).take(MAX_RECENT)
        s.copy(queries = s.queries + 1, blocked = s.blocked + 1, recentBlocked = recent)
    }

    private companion object {
        const val MAX_RECENT = 100
    }
}
