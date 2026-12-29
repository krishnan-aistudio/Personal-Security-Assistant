package com.cybershield.app.shield

import com.cybershield.domain.engine.dns.BlockCategory
import com.google.common.truth.Truth.assertThat
import org.junit.Test

class WebShieldMonitorTest {

    private val monitor = WebShieldMonitor().apply { started(now = 0L) }

    @Test fun firstLookupOfATrackerAsksAndLaterOnesCollectApps() {
        val (first, firstIsNew) = monitor.asked("googlesyndication.com", "pagead2.googlesyndication.com", "Chrome", now = 1L)
        assertThat(firstIsNew).isTrue()
        assertThat(first.apps).containsExactly("Chrome")

        val (second, secondIsNew) = monitor.asked("googlesyndication.com", "tpc.googlesyndication.com", "YouTube", now = 2L)
        assertThat(secondIsNew).isFalse()
        assertThat(second.apps).containsExactly("Chrome", "YouTube").inOrder()
        assertThat(second.hits).isEqualTo(2)
        assertThat(second.lastDomain).isEqualTo("tpc.googlesyndication.com")

        monitor.asked("googlesyndication.com", "pagead2.googlesyndication.com", "Chrome", now = 3L)
        assertThat(monitor.status.value.pendingTrackers.single().apps).hasSize(2)
    }

    @Test fun decidingRemovesTheQuestion() {
        monitor.asked("doubleclick.net", "ad.doubleclick.net", null, now = 1L)
        monitor.decided("doubleclick.net")
        assertThat(monitor.status.value.pendingTrackers).isEmpty()
    }

    @Test fun blockedLookupsKeepTheirApp() {
        monitor.blocked(BlockedQuery("evil.example", BlockCategory.SCAM, "evil.example", at = 1L, app = "WhatsApp"))
        assertThat(monitor.status.value.recentBlocked.single().app).isEqualTo("WhatsApp")
    }

    @Test fun stoppingForgetsEverything() {
        monitor.asked("doubleclick.net", "ad.doubleclick.net", "Chrome", now = 1L)
        monitor.blocked(BlockedQuery("evil.example", BlockCategory.SCAM, "evil.example", at = 1L, app = "Chrome"))
        monitor.stopped()
        assertThat(monitor.status.value.pendingTrackers).isEmpty()
        assertThat(monitor.status.value.recentBlocked).isEmpty()
    }

    @Test fun repeatBlocksOfOneSiteAreCountedNotLost() {
        repeat(3) { monitor.blocked(BlockedQuery("ads.example", BlockCategory.TRACKER, "ads.example", at = it.toLong(), app = "Chrome")) }
        monitor.blocked(BlockedQuery("evil.example", BlockCategory.SCAM, "evil.example", at = 9L, app = null))
        val status = monitor.status.value
        assertThat(status.blocked).isEqualTo(4)
        assertThat(status.recentBlocked.map { it.domain to it.count }).containsExactly("evil.example" to 1, "ads.example" to 3).inOrder()
        assertThat(status.recentBlocked.sumOf { it.count }.toLong()).isEqualTo(status.blocked)
        assertThat(status.blockedByApp).containsExactly("Chrome", 3, WebShieldMonitor.UNKNOWN_APP, 1)
    }

    @Test fun liveFeedShowsEveryKindOfLookupWithItsApp() {
        monitor.allowed("example.com", "Chrome", now = 1L)
        monitor.asked("doubleclick.net", "ad.doubleclick.net", "YouTube", now = 2L)
        monitor.blocked(BlockedQuery("evil.example", BlockCategory.SCAM, "evil.example", at = 3L, app = "WhatsApp"))
        val feed = monitor.status.value.recentLookups
        assertThat(feed.map { Triple(it.domain, it.app, it.outcome) }).containsExactly(
            Triple("evil.example", "WhatsApp", LookupOutcome.BLOCKED),
            Triple("ad.doubleclick.net", "YouTube", LookupOutcome.ASKED),
            Triple("example.com", "Chrome", LookupOutcome.ALLOWED),
        ).inOrder()
        assertThat(monitor.status.value.queries).isEqualTo(3)
    }
}
