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
}
