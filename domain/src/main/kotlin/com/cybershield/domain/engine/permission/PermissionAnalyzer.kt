package com.cybershield.domain.engine.permission

/** Raw facts about an installed app, gathered by the platform layer. */
data class InstalledAppInfo(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val requestedPermissions: Set<String>,
    val grantedPermissions: Set<String>,
    val versionName: String? = null,
    val firstInstallTime: Long = 0L,
    val lastUpdateTime: Long = 0L,
    val targetSdk: Int = 0,
)

/** Groups of permissions that give access to sensitive data or hardware. */
enum class PermissionGroup(
    val title: String,
    val whyItMatters: String,
    val sensitivity: Int,
) {
    CAMERA("Camera", "Can take photos and record video whenever the app is in use.", 3),
    MICROPHONE("Microphone", "Can record audio, including conversations around you.", 3),
    LOCATION("Location", "Can see where you are and where you go. Background location reveals your daily routine.", 3),
    CONTACTS("Contacts", "Can read names and numbers of everyone you know, which scammers use for fake messages.", 2),
    SMS("SMS", "Can read your text messages, including bank OTPs, or send messages on your behalf.", 4),
    CALL_LOG("Call history", "Can see who you call and who calls you.", 3),
    PHONE("Phone", "Can make calls or read your phone number and network details.", 2),
    CALENDAR("Calendar", "Can read your appointments and meeting details.", 1),
    STORAGE("Photos and files", "Can read photos, videos, documents or other files on your device.", 2),
    BODY_SENSORS("Body sensors", "Can read health data such as heart rate.", 2),
    NEARBY_DEVICES("Nearby devices", "Can find and connect to Bluetooth and nearby devices, which can reveal your location.", 1),
    PHYSICAL_ACTIVITY("Physical activity", "Can detect walking, running or driving.", 1),
    INSTALL_APPS("Install other apps", "Can install other apps on your phone. Rarely needed outside app stores and file managers.", 3),
    DISPLAY_OVER_APPS("Display over other apps", "Can draw on top of other apps, which can be abused to hide or fake screens.", 3),
}

data class PermissionGrant(
    val group: PermissionGroup,
    val permissions: List<String>,
    val granted: Boolean,
    /** Extra detail, e.g. background location. */
    val note: String? = null,
)

/** How much attention an app's permissions deserve. This is NOT a malware verdict. */
enum class ReviewPriority(val label: String) {
    NONE("No sensitive access granted"),
    LOW("Little sensitive access"),
    REVIEW("Worth a quick review"),
    HIGH("Broad sensitive access, review recommended"),
}

data class AppPermissionReport(
    val app: InstalledAppInfo,
    val grants: List<PermissionGrant>,
    val priority: ReviewPriority,
    val observations: List<String>,
) {
    val grantedGroups: List<PermissionGroup> get() = grants.filter { it.granted }.map { it.group }
    fun has(group: PermissionGroup): Boolean = grants.any { it.group == group && it.granted }
}

interface PermissionAnalyzer {
    fun analyze(app: InstalledAppInfo): AppPermissionReport
    fun groupFor(permission: String): PermissionGroup?
}

class DefaultPermissionAnalyzer : PermissionAnalyzer {

    override fun groupFor(permission: String): PermissionGroup? = PERMISSION_GROUPS[permission]

    override fun analyze(app: InstalledAppInfo): AppPermissionReport {
        val byGroup = app.requestedPermissions
            .mapNotNull { permission -> groupFor(permission)?.let { it to permission } }
            .groupBy({ it.first }, { it.second })

        val grants = byGroup.map { (group, permissions) ->
            val granted = permissions.any { it in app.grantedPermissions }
            val note = when {
                group == PermissionGroup.LOCATION && BACKGROUND_LOCATION in app.grantedPermissions ->
                    "Includes access while the app is not in use (background location)."
                group == PermissionGroup.LOCATION && FINE_LOCATION !in app.grantedPermissions && granted ->
                    "Approximate location only."
                group == PermissionGroup.SMS && "android.permission.SEND_SMS" in app.grantedPermissions ->
                    "Can also send SMS, which may cost money."
                else -> null
            }
            PermissionGrant(group, permissions.sorted(), granted, note)
        }.sortedWith(compareByDescending<PermissionGrant> { it.granted }.thenByDescending { it.group.sensitivity })

        val granted = grants.filter { it.granted }.map { it.group }.toSet()
        val weight = granted.sumOf { it.sensitivity } +
            (if (BACKGROUND_LOCATION in app.grantedPermissions) 2 else 0)

        val observations = buildList {
            if (PermissionGroup.SMS in granted) {
                add("Has SMS access. Only your default messaging app or a trusted banking app usually needs it.")
            }
            if (PermissionGroup.SMS in granted && PermissionGroup.CONTACTS in granted) {
                add("Can read both SMS and contacts. Make sure you trust this app.")
            }
            if (BACKGROUND_LOCATION in app.grantedPermissions) {
                add("Can track location in the background.")
            }
            if (PermissionGroup.CAMERA in granted && PermissionGroup.MICROPHONE in granted) {
                add("Can use both camera and microphone. Normal for video calling apps.")
            }
            if (PermissionGroup.INSTALL_APPS in byGroup.keys) {
                add("Can request to install other apps.")
            }
            if (!app.isSystemApp && app.targetSdk in 1 until MODERN_TARGET_SDK) {
                add("Built for an older Android version (target API ${app.targetSdk}), so it may miss newer privacy protections.")
            }
        }

        val priority = when {
            granted.isEmpty() -> ReviewPriority.NONE
            weight >= 9 || PermissionGroup.SMS in granted -> ReviewPriority.HIGH
            weight >= 5 -> ReviewPriority.REVIEW
            else -> ReviewPriority.LOW
        }
        return AppPermissionReport(app, grants, priority, observations)
    }

    companion object {
        const val FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
        const val BACKGROUND_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
        const val MODERN_TARGET_SDK = 31

        val PERMISSION_GROUPS: Map<String, PermissionGroup> = buildMap {
            fun put(group: PermissionGroup, vararg names: String) = names.forEach { put("android.permission.$it", group) }
            put(PermissionGroup.CAMERA, "CAMERA")
            put(PermissionGroup.MICROPHONE, "RECORD_AUDIO")
            put(PermissionGroup.LOCATION, "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION")
            put(PermissionGroup.CONTACTS, "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS")
            put(PermissionGroup.SMS, "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH")
            put(PermissionGroup.CALL_LOG, "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS")
            put(PermissionGroup.PHONE, "CALL_PHONE", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "ANSWER_PHONE_CALLS", "ADD_VOICEMAIL", "USE_SIP")
            put(PermissionGroup.CALENDAR, "READ_CALENDAR", "WRITE_CALENDAR")
            put(
                PermissionGroup.STORAGE,
                "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO",
                "READ_MEDIA_AUDIO", "READ_MEDIA_VISUAL_USER_SELECTED", "MANAGE_EXTERNAL_STORAGE",
            )
            put(PermissionGroup.BODY_SENSORS, "BODY_SENSORS", "BODY_SENSORS_BACKGROUND")
            put(PermissionGroup.NEARBY_DEVICES, "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "BLUETOOTH_ADVERTISE", "NEARBY_WIFI_DEVICES", "UWB_RANGING")
            put(PermissionGroup.PHYSICAL_ACTIVITY, "ACTIVITY_RECOGNITION")
            put(PermissionGroup.INSTALL_APPS, "REQUEST_INSTALL_PACKAGES")
            put(PermissionGroup.DISPLAY_OVER_APPS, "SYSTEM_ALERT_WINDOW")
        }
    }
}
