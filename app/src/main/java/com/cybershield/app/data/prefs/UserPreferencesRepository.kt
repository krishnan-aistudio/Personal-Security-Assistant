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

    private object Keys {
        val ONBOARDING_DONE = booleanPreferencesKey("onboarding_completed")
        val THEME = stringPreferencesKey("theme_mode")
        val SAVE_HISTORY = booleanPreferencesKey("save_history")
        val LAST_PERMISSION_REVIEW = longPreferencesKey("last_permission_review")
        val ARTICLES_READ = stringSetPreferencesKey("articles_read")
        val MOCK_PRODUCT = stringPreferencesKey("mock_subscription_product")
        val MOCK_EXPIRES = longPreferencesKey("mock_subscription_expires")
    }
}
