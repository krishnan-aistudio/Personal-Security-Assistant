package com.cybershield.domain.engine.apk

import com.cybershield.domain.model.Finding
import com.cybershield.domain.model.Recommendation
import com.cybershield.domain.model.RiskAssessment
import com.cybershield.domain.model.RiskLevel
import com.cybershield.domain.model.Severity

/** Where the facts about an app came from. */
enum class ApkSource {
    /** An .apk file the user picked or shared, not installed yet. */
    FILE,
    /** An app that is already installed on the phone. */
    INSTALLED,
}

/**
 * Facts about an app package, gathered by the platform layer from PackageManager.
 * Everything is optional because an APK file reveals less than an installed app.
 */
data class ApkFacts(
    val source: ApkSource,
    /** File name of an APK file, e.g. "Wedding_Invitation.apk". */
    val fileName: String? = null,
    val appLabel: String? = null,
    val packageName: String? = null,
    val requestedPermissions: Set<String> = emptySet(),
    val hasAccessibilityService: Boolean = false,
    val hasNotificationListener: Boolean = false,
    val hasDeviceAdmin: Boolean = false,
    /** Null when unknown (for example for APK files). */
    val hasLauncherIcon: Boolean? = null,
    /** Package name of the store or app that installed it. Null when unknown or sideloaded. */
    val installerPackage: String? = null,
    val isSystemApp: Boolean = false,
    val targetSdk: Int = 0,
    /** True when PackageManager couldn't read the file as an app at all. */
    val unreadable: Boolean = false,
)

data class ApkScanResult(
    val facts: ApkFacts,
    val assessment: RiskAssessment,
) {
    /** High or very high risk: the app should not be installed, or should be removed. */
    val shouldQuarantine: Boolean get() = assessment.level >= RiskLevel.HIGH
    val displayName: String get() = facts.appLabel ?: facts.fileName ?: facts.packageName ?: "Unknown app"
}

interface ApkScamAnalyzer {
    fun analyze(facts: ApkFacts): ApkScanResult
}

/**
 * Offline rules for the scam APKs common in India: fake wedding invitations, court summons, e-Challan
 * and electricity disconnection notices sent over WhatsApp or SMS, fake bank "reward" apps, and
 * predatory instant-loan apps. Each rule is explainable and adds points like the other engines.
 */
class RuleBasedApkScamAnalyzer : ApkScamAnalyzer {

    override fun analyze(facts: ApkFacts): ApkScanResult {
        val findings = buildList { addAll(findingsFor(facts)) }
        val unique = findings.distinctBy { it.ruleCode }.sortedByDescending { it.points }
        val score = unique.sumOf { it.points }.coerceIn(0, 100)
        val level = RiskLevel.fromScore(score)
        return ApkScanResult(facts, RiskAssessment(score, level, unique, recommendationFor(facts.source, level)))
    }

    private fun findingsFor(facts: ApkFacts): List<Finding> = buildList {
        val perms = facts.requestedPermissions
        val fileName = facts.fileName?.lowercase().orEmpty()
        val label = facts.appLabel?.lowercase().orEmpty()
        val pkg = facts.packageName?.lowercase().orEmpty()
        val nameText = normalize("$fileName $label")
        val fromStore = facts.installerPackage in TRUSTED_INSTALLERS
        val sideloaded = facts.source == ApkSource.FILE || (!facts.isSystemApp && !fromStore)

        if (facts.unreadable) {
            add(
                Finding(
                    "APK_UNREADABLE", "Couldn't read this file as an app",
                    "The file is damaged, disguised or deliberately malformed. Scam APKs are often built this way to dodge checks.",
                    Severity.HIGH,
                ),
            )
        }

        // Double extension such as "bill.pdf.apk" pretends to be a document or photo.
        DOUBLE_EXTENSION.find(fileName)?.let {
            add(
                Finding(
                    "APK_DOUBLE_EXTENSION", "Disguised as a ${it.groupValues[1].uppercase()} file",
                    "The name ends in .${it.groupValues[1]}.apk, so it looks like a document or photo but is really an app installer.",
                    Severity.CRITICAL, evidence = facts.fileName,
                ),
            )
        }

        // Lure names only matter for files and sideloaded apps; store apps called "Photos" are fine.
        val lures = if (facts.source == ApkSource.FILE) LURES else LURES.filter { it.code != "MEDIA" }
        lures.takeIf { sideloaded }?.firstOrNull { lure -> lure.keywords.any { nameText.hasWordStartingWith(it) } }?.let { lure ->
            add(
                Finding(
                    "APK_LURE_${lure.code}", lure.title, lure.description, Severity.HIGH,
                    evidence = lure.keywords.first { nameText.hasWordStartingWith(it) },
                ),
            )
        }

        val impersonated = IMPERSONATION_TERMS.firstOrNull { term -> Regex("\\b${Regex.escape(term)}\\b").containsMatchIn(nameText) }
        if (impersonated != null && sideloaded) {
            add(
                Finding(
                    "APK_IMPERSONATION", "Claims to be a bank or government app",
                    "Its name mentions \"$impersonated\", but it doesn't come from an app store. Banks and government services only publish apps on official stores.",
                    Severity.HIGH, evidence = facts.appLabel ?: facts.fileName,
                ),
            )
        }

        val loanText = normalize("$label $pkg $fileName")
        val loanTerm = LOAN_TERMS.firstOrNull { loanText.hasWordStartingWith(it) }
        val personalData = perms.filter { it in LOAN_DATA_PERMISSIONS }
        if (loanTerm != null && personalData.isNotEmpty()) {
            add(
                Finding(
                    "APK_PREDATORY_LOAN", "Looks like a predatory loan app",
                    "A loan app that reads your ${personalData.joinToString { LOAN_DATA_PERMISSIONS.getValue(it) }} can use them to harass or shame you and your contacts. RBI rules don't let lenders access contacts or photos.",
                    if (sideloaded) Severity.CRITICAL else Severity.HIGH,
                    evidence = loanTerm,
                ),
            )
        }

        if (perms.any { it in SMS_READ }) {
            add(
                Finding(
                    "APK_READS_SMS", "Can read your SMS and OTPs",
                    "With SMS access an app can read the one-time passwords your bank sends and empty your account.",
                    if (sideloaded) Severity.HIGH else Severity.MEDIUM,
                ),
            )
        }
        if (SEND_SMS in perms && sideloaded) {
            add(
                Finding(
                    "APK_SENDS_SMS", "Can send SMS from your number",
                    "Scam apps send themselves to your contacts this way, or register your number for paid services.",
                    Severity.MEDIUM,
                ),
            )
        }
        if (facts.hasAccessibilityService && sideloaded) {
            add(
                Finding(
                    "APK_ACCESSIBILITY", "Asks to control your screen",
                    "It includes an accessibility service, which lets it read everything on screen and tap buttons for you. Banking trojans use this to steal money.",
                    Severity.HIGH,
                ),
            )
        }
        if (facts.hasNotificationListener && sideloaded) {
            add(
                Finding(
                    "APK_NOTIFICATIONS", "Can read all your notifications",
                    "It can read OTPs and messages as they arrive in your notifications.",
                    Severity.MEDIUM,
                ),
            )
        }
        if (facts.hasDeviceAdmin && sideloaded) {
            add(
                Finding(
                    "APK_DEVICE_ADMIN", "Wants device administrator rights",
                    "Device admin rights can stop you from uninstalling the app or lock your phone.",
                    Severity.HIGH,
                ),
            )
        }
        if (OVERLAY in perms && sideloaded) {
            add(
                Finding(
                    "APK_OVERLAY", "Can draw over other apps",
                    "It can show fake login screens on top of your banking or UPI apps.",
                    Severity.MEDIUM,
                ),
            )
        }
        if (perms.any { it in CALL_CONTROL } && sideloaded) {
            add(
                Finding(
                    "APK_CALL_CONTROL", "Can make or redirect calls",
                    "Some scam apps silently forward your calls so the fraudster receives bank verification calls.",
                    Severity.MEDIUM,
                ),
            )
        }
        if (INSTALL_PACKAGES in perms && sideloaded) {
            add(
                Finding(
                    "APK_INSTALLS_APPS", "Can install more apps",
                    "Droppers start harmless and later install the real malware.",
                    Severity.LOW,
                ),
            )
        }
        if (facts.source == ApkSource.INSTALLED && facts.hasLauncherIcon == false && !facts.isSystemApp && sideloaded) {
            add(
                Finding(
                    "APK_HIDDEN_ICON", "Hides its icon",
                    "It has no icon in your app drawer, a common trick so you forget it's there.",
                    Severity.HIGH,
                ),
            )
        }
        if (facts.targetSdk in 1 until RUNTIME_PERMISSION_SDK && sideloaded) {
            add(
                Finding(
                    "APK_OLD_TARGET", "Built to skip permission prompts",
                    "It targets a very old Android version (API ${facts.targetSdk}), which can get permissions without asking you.",
                    Severity.HIGH,
                ),
            )
        }
        if (sideloaded) {
            add(
                Finding(
                    "APK_OUTSIDE_STORE",
                    if (facts.source == ApkSource.FILE) "App installer from outside an app store" else "Installed from outside an app store",
                    "Apps sent over WhatsApp, SMS or websites skip the store's malware checks.",
                    if (facts.source == ApkSource.FILE) Severity.MEDIUM else Severity.LOW,
                    // Any app file from outside a store deserves at least a "be cautious" verdict.
                    pointsOverride = if (facts.source == ApkSource.FILE) RiskLevel.MEDIUM.minScore else null,
                ),
            )
        }
    }

    private fun recommendationFor(source: ApkSource, level: RiskLevel): Recommendation = when {
        source == ApkSource.FILE && level >= RiskLevel.HIGH -> Recommendation(
            headline = "Don't install this app",
            steps = listOf(
                "Do not open or install it, even if it came from someone you know. Their phone may already be infected.",
                "Delete the file, and delete the message it came in.",
                "Courts, the police, RTO and electricity boards never send notices as app files.",
                "If you already installed it, uninstall it, change your banking passwords and call your bank. In India, report it at cybercrime.gov.in or call 1930.",
            ),
        )
        source == ApkSource.FILE && level == RiskLevel.MEDIUM -> Recommendation(
            headline = "Install only if you trust where it came from",
            steps = listOf(
                "Prefer the same app from the Play Store, where it is checked for malware.",
                "Never grant SMS, accessibility or device admin access to an app you got as a file.",
                "If someone sent it unexpectedly, ask them on a call before opening it.",
            ),
        )
        source == ApkSource.FILE -> Recommendation(
            headline = "No scam signs found, but stay careful",
            steps = listOf(
                "Offline checks can't prove an app is safe.",
                "Prefer installing apps from the Play Store.",
            ),
        )
        level >= RiskLevel.HIGH -> Recommendation(
            headline = "Remove this app",
            steps = listOf(
                "Uninstall it. If Android won't let you, first remove it under Settings > Security > Device admin apps.",
                "Turn off its accessibility access in Settings > Accessibility if it is on.",
                "Change your banking and email passwords from another device, and check recent transactions.",
                "If money was taken, call 1930 or report at cybercrime.gov.in straight away.",
            ),
        )
        level == RiskLevel.MEDIUM -> Recommendation(
            headline = "Review this app",
            steps = listOf(
                "Keep it only if you installed it yourself and know what it is.",
                "Remove permissions it doesn't need in Settings > Apps.",
            ),
        )
        else -> Recommendation(headline = "No scam signs found", steps = listOf("Offline checks can't prove an app is safe."))
    }

    private data class Lure(val code: String, val title: String, val description: String, val keywords: List<String>)

    companion object {
        private const val RUNTIME_PERMISSION_SDK = 23
        private const val SEND_SMS = "android.permission.SEND_SMS"
        private const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
        private const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
        private val SMS_READ = setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS")
        private val CALL_CONTROL = setOf(
            "android.permission.CALL_PHONE", "android.permission.PROCESS_OUTGOING_CALLS", "android.permission.ANSWER_PHONE_CALLS",
        )
        private val LOAN_DATA_PERMISSIONS = mapOf(
            "android.permission.READ_CONTACTS" to "contacts",
            "android.permission.READ_CALL_LOG" to "call history",
            "android.permission.READ_EXTERNAL_STORAGE" to "files",
            "android.permission.READ_MEDIA_IMAGES" to "photos",
        )

        /** Stores whose apps went through a malware review. */
        val TRUSTED_INSTALLERS = setOf(
            "com.android.vending", "com.google.android.packageinstaller.store", "com.amazon.venezia",
            "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.mipicks", "com.xiaomi.market",
            "com.oppo.market", "com.heytap.market", "com.vivo.appstore", "com.indus.appstore",
        )

        private val DOUBLE_EXTENSION = Regex("\\.(pdf|jpe?g|png|docx?|xlsx?|mp4|txt)\\.apk$")

        private val LURES = listOf(
            Lure(
                "WEDDING", "Pretends to be a wedding invitation",
                "Fake wedding cards sent as app files are a common WhatsApp scam. Real invitations are images or PDFs, never apps.",
                listOf("wedding", "marriage", "invitation", "invite", "shaadi", "vivah", "kalyanam", "engagement"),
            ),
            Lure(
                "COURT", "Pretends to be a court or police notice",
                "Courts and the police never send summons or notices as app files.",
                listOf("court", "summon", "warrant", "legal notice", "police", "fir copy", "cyber cell", "cbi notice", "ed notice"),
            ),
            Lure(
                "CHALLAN", "Pretends to be a traffic e-Challan",
                "Fake e-Challan apps steal bank and OTP details. Real challans are checked on echallan.parivahan.gov.in.",
                listOf("challan", "e challan", "echallan", "rto", "parivahan", "traffic fine", "vahan", "fastag"),
            ),
            Lure(
                "POWER", "Pretends to be an electricity bill or power-cut notice",
                "Electricity boards never ask you to install an app to avoid disconnection.",
                listOf("electricity", "power cut", "disconnection", "light bill", "kseb", "bescom", "tneb", "tangedco", "mseb", "mahadiscom", "bses", "tata power", "adani electricity", "kseb bill"),
            ),
            Lure(
                "REWARD", "Pretends to be a bank reward, refund or KYC update",
                "\"Reward points\", tax refunds and KYC updates are never delivered as app files.",
                listOf("reward", "redeem", "kyc", "refund", "cashback", "yono", "aadhaar update", "pan update", "pm kisan", "income tax"),
            ),
            Lure(
                "DELIVERY", "Pretends to be a parcel or courier notice",
                "Courier companies don't send app files to track parcels.",
                listOf("courier", "parcel", "delivery", "india post", "customs", "dtdc", "bluedart"),
            ),
            Lure(
                "MEDIA", "Pretends to be a photo, video or document",
                "Photos, videos and documents never need to be installed. This is an app pretending to be a file.",
                listOf("photo", "video", "img", "image", "document", "invoice", "bill copy", "receipt", "screenshot"),
            ),
        )

        private val IMPERSONATION_TERMS = listOf(
            "sbi", "hdfc", "icici", "axis bank", "kotak", "canara", "pnb", "bank of baroda", "union bank", "federal bank",
            "indusind", "yes bank", "idfc", "rbl", "south indian bank", "bank", "aadhaar", "uidai", "income tax", "gst",
            "epfo", "pm kisan", "parivahan", "kseb", "bescom", "tneb", "mseb", "police", "court", "npci", "bhim",
        )

        private val LOAN_TERMS = listOf(
            "loan", "lend", "kredit", "borrow", "instant cash", "quick cash", "cash advance", "rupee", "paisa", "udhaar",
        )

        /** True when [term] appears at the start of a word, so "lend" doesn't match "calendar". */
        internal fun String.hasWordStartingWith(term: String): Boolean =
            Regex("(^|[^a-z0-9])${Regex.escape(term)}").containsMatchIn(this)

        /** Lower-cases and turns separators (_ - .) into spaces so "e-challan_2024.apk" matches "e challan". */
        internal fun normalize(text: String): String =
            text.lowercase().replace(Regex("[_\\-.+()\\[\\]]+"), " ").replace(Regex("\\s+"), " ").trim()
    }
}
