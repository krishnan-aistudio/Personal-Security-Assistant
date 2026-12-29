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
    /** How many times this site was blocked since the shield started. */
    val count: Int = 1,
)

/** What happened to one lookup. */
enum class LookupOutcome { ALLOWED, BLOCKED, ASKED }

/** One DNS lookup, for the live feed: which site, which app, and what the shield did. */
data class LookupEvent(val domain: String, val app: String?, val outcome: LookupOutcome, val at: Long)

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
    /** Every blocked site since the shield started, most recent first, with how often. Memory only. */
    val recentBlocked: List<BlockedQuery> = emptyList(),
    /** The latest lookups of any kind, newest first, for the live feed. Memory only. */
    val recentLookups: List<LookupEvent> = emptyList(),
    /** Blocked lookups per app ("Unknown app" when Android couldn't tell). */
    val blockedByApp: Map<String, Int> = emptyMap(),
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
        it.copy(
            running = false, mode = ShieldMode.OFF, firewallApps = 0, recentBlocked = emptyList(), recentLookups = emptyList(),
            blockedByApp = emptyMap(), pendingTrackers = emptyList(), error = error,
        )
    }
    fun dropped(count: Long) = _status.update { it.copy(firewallDropped = it.firewallDropped + count) }
    /** A lookup that was let through. */
    fun allowed(domain: String, app: String?, now: Long) = _status.update {
        it.copy(queries = it.queries + 1, recentLookups = it.recentLookups.withEvent(LookupEvent(domain, app, LookupOutcome.ALLOWED, now)))
    }
    fun privateDnsBypass(active: Boolean) = _status.update { it.copy(privateDnsBypass = active) }

    fun blocked(query: BlockedQuery) = _status.update { s ->
        val previous = s.recentBlocked.firstOrNull { it.domain == query.domain }
        val entry = query.copy(count = (previous?.count ?: 0) + 1, app = query.app ?: previous?.app)
        val recent = (listOf(entry) + s.recentBlocked.filterNot { it.domain == query.domain }).take(MAX_BLOCKED_SITES)
        val appName = query.app ?: UNKNOWN_APP
        s.copy(
            queries = s.queries + 1,
            blocked = s.blocked + 1,
            recentBlocked = recent,
            recentLookups = s.recentLookups.withEvent(LookupEvent(query.domain, query.app, LookupOutcome.BLOCKED, query.at)),
            blockedByApp = s.blockedByApp + (appName to (s.blockedByApp[appName] ?: 0) + 1),
        )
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
            s.copy(
                queries = s.queries + 1,
                pendingTrackers = (listOf(entry) + others).take(MAX_PENDING),
                recentLookups = s.recentLookups.withEvent(LookupEvent(domain, app, LookupOutcome.ASKED, now)),
            )
        }
        return result!!
    }

    /** The user blocked or allowed [matchedRule]: it no longer waits for a choice. */
    fun decided(matchedRule: String) = _status.update { s ->
        s.copy(pendingTrackers = s.pendingTrackers.filterNot { it.matchedRule == matchedRule })
    }

    private fun List<LookupEvent>.withEvent(event: LookupEvent) = (listOf(event) + this).take(MAX_LOOKUPS)

    companion object {
        const val UNKNOWN_APP = "Unknown app"
        private const val MAX_BLOCKED_SITES = 500
        private const val MAX_PENDING = 100
        private const val MAX_LOOKUPS = 100
    }
}
