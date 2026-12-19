package com.cybershield.app.data.platform

import javax.inject.Inject
import javax.inject.Singleton

/**
 * Holds text shared to CyberShield from another app until the matching scanner screen consumes it.
 * Kept in memory only, so shared messages are never written to disk or navigation state.
 */
@Singleton
class SharedInputHolder @Inject constructor() {
    @Volatile private var pending: String? = null

    fun put(text: String) {
        pending = text.take(MAX_LENGTH)
    }

    fun consume(): String? = pending.also { pending = null }

    private companion object {
        const val MAX_LENGTH = 5_000
    }
}
