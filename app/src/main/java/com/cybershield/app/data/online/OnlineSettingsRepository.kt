package com.cybershield.app.data.online

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import com.cybershield.domain.online.OnlineFeature
import com.cybershield.domain.online.OnlineSettings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException
import java.util.Locale
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

data class OnlinePreferences(
    val settings: OnlineSettings = OnlineSettings(),
    /** Two-letter region for scam alerts, e.g. "IN". */
    val alertRegion: String = defaultRegion(),
    val lastAlertId: Long = 0L,
    /** Recovery code of the encrypted backup, kept so automatic backups can run. Never sent anywhere. */
    val backupCode: String? = null,
    val lastBackupAt: Long = 0L,
) {
    companion object {
        fun defaultRegion(): String = Locale.getDefault().country.takeIf { it.length == 2 }?.uppercase() ?: "IN"
    }
}

@Singleton
class OnlineSettingsRepository @Inject constructor(
    private val dataStore: DataStore<Preferences>,
) {
    val preferences: Flow<OnlinePreferences> = dataStore.data
        .catch { error -> if (error is IOException) emit(emptyPreferences()) else throw error }
        .map { prefs ->
            OnlinePreferences(
                settings = OnlineSettings(
                    masterEnabled = prefs[Keys.MASTER] ?: false,
                    enabledFeatures = prefs[Keys.FEATURES].orEmpty()
                        .mapNotNull { name -> OnlineFeature.entries.firstOrNull { it.name == name } }
                        .toSet(),
                ),
                alertRegion = prefs[Keys.REGION] ?: OnlinePreferences.defaultRegion(),
                lastAlertId = prefs[Keys.LAST_ALERT] ?: 0L,
                backupCode = prefs[Keys.BACKUP_CODE],
                lastBackupAt = prefs[Keys.LAST_BACKUP] ?: 0L,
            )
        }

    val settings: Flow<OnlineSettings> = preferences.map { it.settings }

    suspend fun current(): OnlinePreferences = preferences.first()

    suspend fun isActive(feature: OnlineFeature): Boolean = current().settings.isActive(feature)

    suspend fun setMasterEnabled(enabled: Boolean) = dataStore.edit { it[Keys.MASTER] = enabled }

    suspend fun setFeatureEnabled(feature: OnlineFeature, enabled: Boolean) = dataStore.edit {
        val current = it[Keys.FEATURES].orEmpty()
        it[Keys.FEATURES] = if (enabled) current + feature.name else current - feature.name
        if (enabled) it[Keys.MASTER] = true
    }

    suspend fun setAlertRegion(region: String) = dataStore.edit { it[Keys.REGION] = region.uppercase() }
    suspend fun setLastAlertId(id: Long) = dataStore.edit { it[Keys.LAST_ALERT] = id }

    suspend fun setBackupCode(code: String?) = dataStore.edit {
        if (code == null) it.remove(Keys.BACKUP_CODE) else it[Keys.BACKUP_CODE] = code
    }

    suspend fun setLastBackupAt(at: Long) = dataStore.edit { it[Keys.LAST_BACKUP] = at }

    /**
     * Random identifier used only to rate-limit requests and to count each scam report once.
     * It is not linked to the device, an account or any other identifier, and can be reset.
     */
    suspend fun installId(): String {
        dataStore.data.first()[Keys.INSTALL_ID]?.let { return it }
        val id = UUID.randomUUID().toString()
        dataStore.edit { prefs -> if (prefs[Keys.INSTALL_ID] == null) prefs[Keys.INSTALL_ID] = id }
        return dataStore.data.first()[Keys.INSTALL_ID] ?: id
    }

    suspend fun resetInstallId() = dataStore.edit { it.remove(Keys.INSTALL_ID) }

    /** Turns every online feature off and forgets online identifiers. */
    suspend fun disableAll() = dataStore.edit {
        it[Keys.MASTER] = false
        it.remove(Keys.FEATURES)
        it.remove(Keys.INSTALL_ID)
    }

    private object Keys {
        val MASTER = booleanPreferencesKey("online_master")
        val FEATURES = stringSetPreferencesKey("online_features")
        val REGION = stringPreferencesKey("online_alert_region")
        val LAST_ALERT = longPreferencesKey("online_last_alert_id")
        val BACKUP_CODE = stringPreferencesKey("online_backup_code")
        val LAST_BACKUP = longPreferencesKey("online_last_backup")
        val INSTALL_ID = stringPreferencesKey("online_install_id")
    }
}
