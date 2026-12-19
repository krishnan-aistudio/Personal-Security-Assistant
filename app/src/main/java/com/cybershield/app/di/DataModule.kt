package com.cybershield.app.di

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.preferencesDataStoreFile
import androidx.room.Room
import com.cybershield.app.data.learn.LearnRepository
import com.cybershield.app.data.learn.LocalLearnRepository
import com.cybershield.app.data.local.CyberShieldDatabase
import com.cybershield.app.data.local.ScanHistoryDao
import com.cybershield.app.data.local.SecurityRuleDao
import com.cybershield.app.data.platform.AndroidInstalledAppsRepository
import com.cybershield.app.data.platform.InstalledAppsRepository
import com.cybershield.app.data.repository.ApplicationScope
import com.cybershield.app.data.repository.Clock
import com.cybershield.app.data.repository.IoDispatcher
import com.cybershield.app.data.repository.ScanHistoryRepositoryImpl
import com.cybershield.app.data.repository.SecurityRuleRepositoryImpl
import com.cybershield.app.data.security.KeystoreInputHasher
import com.cybershield.domain.repository.InputHasher
import com.cybershield.domain.repository.ScanHistoryRepository
import com.cybershield.domain.repository.SecurityRuleRepository
import dagger.Binds
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object DataProvidersModule {

    @Provides @Singleton
    fun database(@ApplicationContext context: Context): CyberShieldDatabase =
        Room.databaseBuilder(context, CyberShieldDatabase::class.java, CyberShieldDatabase.NAME).build()

    @Provides fun scanHistoryDao(db: CyberShieldDatabase): ScanHistoryDao = db.scanHistoryDao()
    @Provides fun securityRuleDao(db: CyberShieldDatabase): SecurityRuleDao = db.securityRuleDao()

    @Provides @Singleton
    fun preferencesDataStore(@ApplicationContext context: Context): DataStore<Preferences> =
        PreferenceDataStoreFactory.create { context.preferencesDataStoreFile("cybershield_prefs") }

    @Provides @IoDispatcher
    fun ioDispatcher(): CoroutineDispatcher = Dispatchers.IO

    @Provides @Singleton @ApplicationScope
    fun applicationScope(): CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Provides @Singleton
    fun clock(): Clock = Clock { System.currentTimeMillis() }
}

@Module
@InstallIn(SingletonComponent::class)
abstract class DataBindingsModule {
    @Binds abstract fun scanHistoryRepository(impl: ScanHistoryRepositoryImpl): ScanHistoryRepository
    @Binds abstract fun securityRuleRepository(impl: SecurityRuleRepositoryImpl): SecurityRuleRepository
    @Binds abstract fun inputHasher(impl: KeystoreInputHasher): InputHasher
    @Binds abstract fun installedAppsRepository(impl: AndroidInstalledAppsRepository): InstalledAppsRepository
    @Binds abstract fun learnRepository(impl: LocalLearnRepository): LearnRepository
}
