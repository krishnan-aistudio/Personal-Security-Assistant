package com.cybershield.app.data.prefs

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import com.cybershield.app.ui.theme.ThemeMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

data class UserPreferences(
    val onboardingCompleted: Boolean = false,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    /** When off, scans are analysed but nothing is written to the database. */
    val saveHistory: Boolean = true,
    val lastPermissionReviewAt: Long = 0L,
    val articlesRead: Set<String> = emptySet(),
    /** Development-only state for the mock billing repository. */
    val mockSubscriptionProductId: String? = null,
    val mockSubscriptionExpiresAt: Long = 0L,
    /** Web shield (on-device DNS firewall) settings. */
    val webShieldWanted: Boolean = false,
    val webShieldBlockScams: Boolean = true,
    val webShieldBlockTrackers: Boolean = true,
    val webShieldAllowed: Set<String> = emptySet(),
    val webShieldBlocked: Set<String> = emptySet(),
    /** Ask before blocking a tracker or ad domain the user hasn't decided on yet. */
    val webShieldAskTrackers: Boolean = true,
    /** App firewall: package names whose internet access is cut off while [firewallEnabled] is on. */
    val firewallEnabled: Boolean = false,
    val firewallBlockedApps: Set<String> = emptySet(),
)

@Singleton
class UserPreferencesRepository @Inject constructor(
    private val dataStore: DataStore<Preferences>,
) {
    val preferences: Flow<UserPreferences> = dataStore.data
        .catch { error -> if (error is IOException) emit(emptyPreferences()) else throw error }
        .map { prefs ->
            UserPreferences(
                onboardingCompleted = prefs[Keys.ONBOARDING_DONE] ?: false,
                themeMode = prefs[Keys.THEME]?.let { runCatching { ThemeMode.valueOf(it) }.getOrNull() } ?: ThemeMode.SYSTEM,
                saveHistory = prefs[Keys.SAVE_HISTORY] ?: true,
                lastPermissionReviewAt = prefs[Keys.LAST_PERMISSION_REVIEW] ?: 0L,
                articlesRead = prefs[Keys.ARTICLES_READ] ?: emptySet(),
                mockSubscriptionProductId = prefs[Keys.MOCK_PRODUCT],
                mockSubscriptionExpiresAt = prefs[Keys.MOCK_EXPIRES] ?: 0L,
                webShieldWanted = prefs[Keys.SHIELD_WANTED] ?: false,
                webShieldBlockScams = prefs[Keys.SHIELD_SCAMS] ?: true,
                webShieldBlockTrackers = prefs[Keys.SHIELD_TRACKERS] ?: true,
                webShieldAllowed = prefs[Keys.SHIELD_ALLOWED] ?: emptySet(),
                webShieldBlocked = prefs[Keys.SHIELD_BLOCKED] ?: emptySet(),
                webShieldAskTrackers = prefs[Keys.SHIELD_ASK_TRACKERS] ?: true,
                firewallEnabled = prefs[Keys.FIREWALL_ENABLED] ?: false,
                firewallBlockedApps = prefs[Keys.FIREWALL_BLOCKED] ?: emptySet(),
            )
        }

    suspend fun current(): UserPreferences = preferences.first()

    suspend fun setOnboardingCompleted() = dataStore.edit { it[Keys.ONBOARDING_DONE] = true }
    suspend fun setThemeMode(mode: ThemeMode) = dataStore.edit { it[Keys.THEME] = mode.name }
    suspend fun setSaveHistory(enabled: Boolean) = dataStore.edit { it[Keys.SAVE_HISTORY] = enabled }
    suspend fun markPermissionReview(at: Long) = dataStore.edit { it[Keys.LAST_PERMISSION_REVIEW] = at }
    suspend fun markArticleRead(id: String) = dataStore.edit {
        it[Keys.ARTICLES_READ] = (it[Keys.ARTICLES_READ] ?: emptySet()) + id
    }

    suspend fun setMockSubscription(productId: String?, expiresAt: Long) = dataStore.edit {
        if (productId == null) {
            it.remove(Keys.MOCK_PRODUCT)
            it.remove(Keys.MOCK_EXPIRES)
        } else {
            it[Keys.MOCK_PRODUCT] = productId
            it[Keys.MOCK_EXPIRES] = expiresAt
        }
    }

    suspend fun setWebShieldWanted(wanted: Boolean) = dataStore.edit { it[Keys.SHIELD_WANTED] = wanted }
    suspend fun setWebShieldBlockScams(enabled: Boolean) = dataStore.edit { it[Keys.SHIELD_SCAMS] = enabled }
    suspend fun setWebShieldBlockTrackers(enabled: Boolean) = dataStore.edit { it[Keys.SHIELD_TRACKERS] = enabled }
    suspend fun setWebShieldAskTrackers(enabled: Boolean) = dataStore.edit { it[Keys.SHIELD_ASK_TRACKERS] = enabled }

    /** Moves [domain] to the allow list (removing it from the block list), or removes it when [allowed] is false. */
    suspend fun setWebShieldAllowed(domain: String, allowed: Boolean) = dataStore.edit {
        val current = it[Keys.SHIELD_ALLOWED] ?: emptySet()
        it[Keys.SHIELD_ALLOWED] = if (allowed) current + domain else current - domain
        if (allowed) it[Keys.SHIELD_BLOCKED] = (it[Keys.SHIELD_BLOCKED] ?: emptySet()) - domain
    }

    /** Moves [domain] to the block list (removing it from the allow list), or removes it when [blocked] is false. */
    suspend fun setWebShieldBlocked(domain: String, blocked: Boolean) = dataStore.edit {
        val current = it[Keys.SHIELD_BLOCKED] ?: emptySet()
        it[Keys.SHIELD_BLOCKED] = if (blocked) current + domain else current - domain
        if (blocked) it[Keys.SHIELD_ALLOWED] = (it[Keys.SHIELD_ALLOWED] ?: emptySet()) - domain
    }

    suspend fun setFirewallEnabled(enabled: Boolean) = dataStore.edit { it[Keys.FIREWALL_ENABLED] = enabled }

    /** Blocks or unblocks [packageName]. Blocking an app also turns the firewall on, since that's what the user expects. */
    suspend fun setFirewallBlocked(packageName: String, blocked: Boolean) = dataStore.edit {
        val current = it[Keys.FIREWALL_BLOCKED] ?: emptySet()
        it[Keys.FIREWALL_BLOCKED] = if (blocked) current + packageName else current - packageName
        if (blocked) it[Keys.FIREWALL_ENABLED] = true
    }

    /** Called when the user switches CyberShield's VPN off from Android settings, or another VPN replaces it. */
    suspend fun turnOffVpnFeatures() = dataStore.edit {
        it[Keys.SHIELD_WANTED] = false
        it[Keys.FIREWALL_ENABLED] = false
    }

    private object Keys {
        val ONBOARDING_DONE = booleanPreferencesKey("onboarding_completed")
        val THEME = stringPreferencesKey("theme_mode")
        val SAVE_HISTORY = booleanPreferencesKey("save_history")
        val LAST_PERMISSION_REVIEW = longPreferencesKey("last_permission_review")
        val ARTICLES_READ = stringSetPreferencesKey("articles_read")
        val MOCK_PRODUCT = stringPreferencesKey("mock_subscription_product")
        val MOCK_EXPIRES = longPreferencesKey("mock_subscription_expires")
        val SHIELD_WANTED = booleanPreferencesKey("web_shield_wanted")
        val SHIELD_SCAMS = booleanPreferencesKey("web_shield_block_scams")
        val SHIELD_TRACKERS = booleanPreferencesKey("web_shield_block_trackers")
        val SHIELD_ALLOWED = stringSetPreferencesKey("web_shield_allowed")
        val SHIELD_BLOCKED = stringSetPreferencesKey("web_shield_blocked")
        val SHIELD_ASK_TRACKERS = booleanPreferencesKey("web_shield_ask_trackers")
        val FIREWALL_ENABLED = booleanPreferencesKey("firewall_enabled")
        val FIREWALL_BLOCKED = stringSetPreferencesKey("firewall_blocked_apps")
    }
}
