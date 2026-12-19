package com.cybershield.domain.engine.checkup

/** Facts the platform layer can read without any special permission. */
data class DeviceSecuritySignals(
    val screenLockEnabled: Boolean,
    val developerOptionsEnabled: Boolean,
    val androidSdk: Int,
    /** Security patch date as yyyy-MM-dd, or null if unknown. */
    val securityPatch: String?,
)

data class HabitSignals(
    val scansLast30Days: Int,
    val permissionsReviewedLast30Days: Boolean,
    val articlesRead: Int,
)

enum class CheckStatus { PASSED, ATTENTION, UNKNOWN }

data class CheckupItem(
    val id: String,
    val title: String,
    val detail: String,
    val status: CheckStatus,
    val weight: Int,
)

/**
 * A "security checkup" score. It reflects only the checks listed in [items] and is deliberately labelled
 * so that it is never mistaken for a guarantee that the device is free of malware.
 */
data class SecurityCheckup(val score: Int, val items: List<CheckupItem>) {
    val passed: Int get() = items.count { it.status == CheckStatus.PASSED }

    companion object {
        const val DISCLAIMER =
            "This score only reflects the checks listed here. It does not mean your device is free of malware."
    }
}

class SecurityCheckupCalculator(private val currentDateProvider: () -> java.time.LocalDate = java.time.LocalDate::now) {

    fun calculate(device: DeviceSecuritySignals, habits: HabitSignals): SecurityCheckup {
        val items = buildList {
            add(
                CheckupItem(
                    "screen_lock",
                    "Screen lock",
                    if (device.screenLockEnabled) "A PIN, pattern, password or biometric protects your phone."
                    else "Set a screen lock so nobody can open your apps if your phone is lost.",
                    if (device.screenLockEnabled) CheckStatus.PASSED else CheckStatus.ATTENTION,
                    25,
                ),
            )
            val patchAgeMonths = patchAgeMonths(device.securityPatch)
            add(
                CheckupItem(
                    "security_patch",
                    "Security updates",
                    when {
                        patchAgeMonths == null -> "The security patch date could not be read."
                        patchAgeMonths <= 3 -> "Your security patch is recent (${device.securityPatch})."
                        else -> "Your security patch is $patchAgeMonths months old. Check Settings > System > Software update."
                    },
                    when {
                        patchAgeMonths == null -> CheckStatus.UNKNOWN
                        patchAgeMonths <= 3 -> CheckStatus.PASSED
                        else -> CheckStatus.ATTENTION
                    },
                    20,
                ),
            )
            add(
                CheckupItem(
                    "android_version",
                    "Supported Android version",
                    if (device.androidSdk >= SUPPORTED_SDK) "Your Android version still receives modern privacy protections."
                    else "Your Android version is old and may no longer receive security fixes.",
                    if (device.androidSdk >= SUPPORTED_SDK) CheckStatus.PASSED else CheckStatus.ATTENTION,
                    15,
                ),
            )
            add(
                CheckupItem(
                    "developer_options",
                    "Developer options",
                    if (device.developerOptionsEnabled) "Developer options are on. Turn them off unless you need them."
                    else "Developer options are off.",
                    if (device.developerOptionsEnabled) CheckStatus.ATTENTION else CheckStatus.PASSED,
                    10,
                ),
            )
            add(
                CheckupItem(
                    "permission_review",
                    "App permission review",
                    if (habits.permissionsReviewedLast30Days) "You reviewed app permissions in the last 30 days."
                    else "Review which apps can use your camera, microphone, location and SMS.",
                    if (habits.permissionsReviewedLast30Days) CheckStatus.PASSED else CheckStatus.ATTENTION,
                    15,
                ),
            )
            add(
                CheckupItem(
                    "awareness",
                    "Scam awareness",
                    if (habits.articlesRead >= 3) "You have read ${habits.articlesRead} safety guides."
                    else "Read at least 3 guides in Learn to spot common scams.",
                    if (habits.articlesRead >= 3) CheckStatus.PASSED else CheckStatus.ATTENTION,
                    15,
                ),
            )
        }
        val scored = items.filter { it.status != CheckStatus.UNKNOWN }
        val total = scored.sumOf { it.weight }
        val earned = scored.filter { it.status == CheckStatus.PASSED }.sumOf { it.weight }
        val score = if (total == 0) 0 else (earned * 100 / total)
        return SecurityCheckup(score, items)
    }

    private fun patchAgeMonths(patch: String?): Int? {
        if (patch.isNullOrBlank()) return null
        val date = runCatching { java.time.LocalDate.parse(patch) }.getOrNull() ?: return null
        val months = java.time.temporal.ChronoUnit.MONTHS.between(date, currentDateProvider()).toInt()
        return months.coerceAtLeast(0)
    }

    companion object {
        /** Android 12 (API 31). Older versions miss many current privacy protections. */
        const val SUPPORTED_SDK = 31
    }
}
