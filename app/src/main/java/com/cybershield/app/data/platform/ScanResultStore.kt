package com.cybershield.app.data.platform

import com.cybershield.domain.usecase.ScanOutcome
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

/**
 * In-memory hand-off of a fresh scan result to the result screen. Results stay in memory only, so the
 * full detail (including evidence from an SMS) is never persisted.
 */
@Singleton
class ScanResultStore @Inject constructor() {
    private val results = object : LinkedHashMap<String, ScanOutcome>(8, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ScanOutcome>?) = size > MAX_ENTRIES
    }

    @Synchronized
    fun put(outcome: ScanOutcome): String = UUID.randomUUID().toString().also { results[it] = outcome }

    @Synchronized
    fun get(key: String): ScanOutcome? = results[key]

    @Synchronized
    fun clear() = results.clear()

    private companion object {
        const val MAX_ENTRIES = 10
    }
}
