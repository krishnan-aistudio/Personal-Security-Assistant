package com.cybershield.app.shield

import com.cybershield.domain.engine.dns.BlockCategory
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import javax.inject.Inject
import javax.inject.Singleton

/** A lookup the web shield blocked. [app] is the app that made it, when Android can tell. */
data class BlockedQuery(
    val domain: String,
    val category: BlockCategory,
    val matchedRule: String,
    val at: Long,
    val app: String? = null,
)

/**
 * A tracker or ad domain that was let through while CyberShield waits for the user to block or allow it.
 * [matchedRule] is the domain the decision applies to (it covers all its subdomains).
 */
data class PendingTracker(
    val matchedRule: String,
    val lastDomain: String,
    val apps: List<String>,
    val hits: Int,
    val firstSeen: Long,
)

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
    /** Trackers waiting for the user's choice, newest first. Memory only, like [recentBlocked]. */
    val pendingTrackers: List<PendingTracker> = emptyList(),
    /** True when Android's Private DNS is set to a specific provider, which bypasses the shield. */
    val privateDnsBypass: Boolean = false,
    val error: String? = null,
)

/**
 * Live status of the web shield, shared between the VPN service and the UI. Nothing here is written
 * to disk: the lists of blocked and pending names exist only while the shield runs, so browsing activity
 * is never stored. Only the user's own block and allow choices are saved.
 */
@Singleton
class WebShieldMonitor @Inject constructor() {
    private val _status = MutableStateFlow(WebShieldStatus())
    val status: StateFlow<WebShieldStatus> = _status.asStateFlow()

    fun started(now: Long, mode: ShieldMode = ShieldMode.WEB_SHIELD, firewallApps: Int = 0) = _status.update {
        WebShieldStatus(running = true, mode = mode, firewallApps = firewallApps, startedAt = now, privateDnsBypass = it.privateDnsBypass)
    }
    fun stopped(error: String? = null) = _status.update {
        it.copy(running = false, mode = ShieldMode.OFF, firewallApps = 0, recentBlocked = emptyList(), pendingTrackers = emptyList(), error = error)
    }
    fun dropped(count: Long) = _status.update { it.copy(firewallDropped = it.firewallDropped + count) }
    fun queried() = _status.update { it.copy(queries = it.queries + 1) }
    fun privateDnsBypass(active: Boolean) = _status.update { it.copy(privateDnsBypass = active) }

    fun blocked(query: BlockedQuery) = _status.update { s ->
        val recent = (listOf(query) + s.recentBlocked.filterNot { it.domain == query.domain }).take(MAX_RECENT)
        s.copy(queries = s.queries + 1, blocked = s.blocked + 1, recentBlocked = recent)
    }

    /**
     * Records a tracker lookup that was let through pending the user's choice.
     * Returns the updated entry, and whether it is new (so the caller knows to ask the user).
     */
    fun asked(matchedRule: String, domain: String, app: String?, now: Long): Pair<PendingTracker, Boolean> {
        var result: Pair<PendingTracker, Boolean>? = null
        _status.update { s ->
            val existing = s.pendingTrackers.firstOrNull { it.matchedRule == matchedRule }
            val entry = if (existing == null) {
                PendingTracker(matchedRule, domain, listOfNotNull(app), hits = 1, firstSeen = now)
            } else {
                existing.copy(
                    lastDomain = domain,
                    apps = if (app == null || app in existing.apps) existing.apps else existing.apps + app,
                    hits = existing.hits + 1,
                )
            }
            result = entry to (existing == null)
            val others = s.pendingTrackers.filterNot { it.matchedRule == matchedRule }
            s.copy(queries = s.queries + 1, pendingTrackers = (listOf(entry) + others).take(MAX_PENDING))
        }
        return result!!
    }

    /** The user blocked or allowed [matchedRule]: it no longer waits for a choice. */
    fun decided(matchedRule: String) = _status.update { s ->
        s.copy(pendingTrackers = s.pendingTrackers.filterNot { it.matchedRule == matchedRule })
    }

    private companion object {
        const val MAX_RECENT = 100
        const val MAX_PENDING = 100
    }
}
