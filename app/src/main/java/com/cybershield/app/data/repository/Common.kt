package com.cybershield.app.data.repository

import javax.inject.Qualifier

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class IoDispatcher

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class ApplicationScope

/** Injectable clock so time-based logic is testable. */
fun interface Clock {
    fun now(): Long
}
