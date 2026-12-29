package com.cybershield.domain.online

/**
 * Every optional online capability. Each one is off until the user turns it on, and each states
 * exactly what leaves the phone. Core offline protection never depends on any of them.
 */
enum class OnlineFeature(
    val title: String,
    val description: String,
    /** Shown before the user enables the feature. */
    val whatIsSent: String,
    val sentTo: String,
    val needsServer: Boolean,
) {
    THREAT_FEEDS(
        "Live threat feeds",
        "Checks links against Google Safe Browsing and abuse.ch URLhaus to catch newly reported scam and malware sites.",
        "Short, anonymous hash prefixes of the link (not the link itself) and the website's domain name.",
        "Your CyberShield server, Google Safe Browsing, abuse.ch",
        needsServer = true,
    ),
    FREE_THREAT_LISTS(
        "Free phishing and malware lists",
        "Checks links against public phishing lists (OpenPhish, Phishunt) and the Quad9 and Cloudflare security DNS services. Works without a CyberShield server or API keys.",
        "The phishing lists are downloaded to your phone and matched there, so links are not sent. For the DNS check, only the website's domain name is sent.",
        "OpenPhish and Phishunt (list downloads), Quad9 and Cloudflare DNS",
        needsServer = false,
    ),
    LINK_EXPANSION(
        "Link expansion",
        "Follows short links and redirects to show where a link really goes, without opening the page.",
        "A request to each website in the redirect chain, as if you had tapped the link (no cookies, no page content loaded).",
        "The websites in the redirect chain",
        needsServer = false,
    ),
    DOMAIN_AGE(
        "Domain age check",
        "Warns when a website was registered only recently, which is common for scam sites.",
        "The website's domain name only.",
        "rdap.org and the domain's official registry",
        needsServer = false,
    ),
    PASSWORD_BREACH(
        "Password breach check",
        "Checks whether a password appears in known data breaches.",
        "The first 5 characters of the password's SHA-1 hash. Your password never leaves the phone.",
        "Have I Been Pwned (Pwned Passwords)",
        needsServer = false,
    ),
    EMAIL_BREACH(
        "E-mail breach alerts",
        "Checks whether your e-mail address appears in known data leaks.",
        "The e-mail address you enter, once, over an encrypted connection. It is not stored.",
        "Your CyberShield server, Have I Been Pwned",
        needsServer = true,
    ),
    APP_REPUTATION(
        "App reputation",
        "Looks up installed apps in the VirusTotal malware database.",
        "A SHA-256 fingerprint of the app's installation file. The app itself is never uploaded.",
        "Your CyberShield server, VirusTotal",
        needsServer = true,
    ),
    SCAM_NUMBERS(
        "Scam number lookup",
        "Shows whether other CyberShield users reported a caller or SMS sender, and lets you report scammers.",
        "A one-way fingerprint (hash) of the number or sender ID, and a random install ID used to count each report once.",
        "Your CyberShield server",
        needsServer = true,
    ),
    WIFI_CHECK(
        "Wi-Fi safety check",
        "Detects open or weakly protected networks, login portals and signs of DNS hijacking.",
        "DNS lookups of public test names (one.one.one.one, dns.google and a random name under example.com). No personal data.",
        "Your network's DNS server",
        needsServer = false,
    ),
    SCAM_ALERTS(
        "Scam alerts",
        "Notifies you about scams spreading in your region, such as new UPI or KYC frauds.",
        "Your chosen region code (for example IN). No account or device identifier.",
        "Your CyberShield server, Firebase Cloud Messaging when push is set up",
        needsServer = true,
    ),
    AI_ANALYSIS(
        "AI message analysis",
        "A deeper, AI-powered check of a suspicious message's wording. You start each check yourself.",
        "The message text with numbers, links, e-mail addresses and UPI IDs removed on the phone first. It is not stored.",
        "Your CyberShield server, Anthropic (Claude)",
        needsServer = true,
    ),
    CLOUD_BACKUP(
        "Encrypted cloud backup",
        "Backs up your redacted scan history and settings so you can restore them on a new phone.",
        "Data encrypted on the phone with a key made from your recovery code. The server cannot read it.",
        "Your CyberShield server",
        needsServer = true,
    ),
}

/** The user's online choices. Nothing goes online unless [masterEnabled] and the feature are both on. */
data class OnlineSettings(
    val masterEnabled: Boolean = false,
    val enabledFeatures: Set<OnlineFeature> = emptySet(),
) {
    fun isActive(feature: OnlineFeature): Boolean = masterEnabled && feature in enabledFeatures
}

/** Which server-side features the configured server reports as set up (from /v1/health). */
data class ServerCapabilities(
    val reachable: Boolean,
    val safeBrowsing: Boolean = false,
    val urlhaus: Boolean = false,
    val appReputation: Boolean = false,
    val emailBreach: Boolean = false,
    val scamNumbers: Boolean = false,
    val scamAlerts: Boolean = false,
    val pushAlerts: Boolean = false,
    val aiAnalysis: Boolean = false,
    val cloudBackup: Boolean = false,
) {
    fun supports(feature: OnlineFeature): Boolean = when (feature) {
        OnlineFeature.THREAT_FEEDS -> safeBrowsing || urlhaus
        OnlineFeature.EMAIL_BREACH -> emailBreach
        OnlineFeature.APP_REPUTATION -> appReputation
        OnlineFeature.SCAM_NUMBERS -> scamNumbers
        OnlineFeature.SCAM_ALERTS -> scamAlerts
        OnlineFeature.AI_ANALYSIS -> aiAnalysis
        OnlineFeature.CLOUD_BACKUP -> cloudBackup
        OnlineFeature.FREE_THREAT_LISTS, OnlineFeature.LINK_EXPANSION, OnlineFeature.DOMAIN_AGE, OnlineFeature.PASSWORD_BREACH, OnlineFeature.WIFI_CHECK -> true
    }

    companion object {
        val UNREACHABLE = ServerCapabilities(reachable = false)
    }
}

/** Result of one online call, so screens can explain why something did not run. */
sealed interface OnlineResult<out T> {
    data class Success<T>(val value: T) : OnlineResult<T>
    /** The user has not enabled this feature. */
    data object Disabled : OnlineResult<Nothing>
    /** No server is configured in this build, or the server lacks the needed API key. */
    data object NotConfigured : OnlineResult<Nothing>
    data object RateLimited : OnlineResult<Nothing>
    data class Failure(val message: String) : OnlineResult<Nothing>
}

inline fun <T, R> OnlineResult<T>.map(transform: (T) -> R): OnlineResult<R> = when (this) {
    is OnlineResult.Success -> OnlineResult.Success(transform(value))
    OnlineResult.Disabled -> OnlineResult.Disabled
    OnlineResult.NotConfigured -> OnlineResult.NotConfigured
    OnlineResult.RateLimited -> OnlineResult.RateLimited
    is OnlineResult.Failure -> this
}

fun <T> OnlineResult<T>.valueOrNull(): T? = (this as? OnlineResult.Success)?.value
