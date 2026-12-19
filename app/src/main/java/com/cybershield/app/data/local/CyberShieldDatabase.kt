package com.cybershield.app.data.local

import androidx.room.Database
import androidx.room.RoomDatabase

@Database(
    entities = [ScanHistoryEntity::class, ScanFindingEntity::class, SecurityRuleEntity::class],
    version = 1,
    exportSchema = true,
)
abstract class CyberShieldDatabase : RoomDatabase() {
    abstract fun scanHistoryDao(): ScanHistoryDao
    abstract fun securityRuleDao(): SecurityRuleDao

    companion object {
        const val NAME = "cybershield.db"
    }
}
