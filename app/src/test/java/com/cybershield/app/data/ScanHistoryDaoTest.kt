package com.cybershield.app.data

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.cybershield.app.data.local.CyberShieldDatabase
import com.cybershield.app.data.local.ScanFindingEntity
import com.cybershield.app.data.local.ScanHistoryEntity
import com.cybershield.app.data.local.toEntity
import com.cybershield.app.data.local.toRule
import com.cybershield.domain.engine.sms.DefaultSmsRules
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class ScanHistoryDaoTest {

    private lateinit var db: CyberShieldDatabase

    @Before fun setUp() {
        db = Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext<Context>(), CyberShieldDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After fun tearDown() = db.close()

    private fun scan(at: Long, type: String = "URL") = ScanHistoryEntity(
        scanType = type, inputHash = "hash$at", riskScore = 40, riskLevel = "MEDIUM", resultSummary = "summary $at", scannedAt = at,
    )

    private fun finding(code: String) = ScanFindingEntity(scanId = 0, ruleCode = code, findingTitle = "t", description = "d", severity = "HIGH")

    @Test fun insertsScanWithFindingsAndReadsThemBack() = runTest {
        val dao = db.scanHistoryDao()
        val id = dao.insertScanWithFindings(scan(1000), listOf(finding("A"), finding("B")))
        val loaded = dao.getWithFindings(id)!!
        assertThat(loaded.scan.resultSummary).isEqualTo("summary 1000")
        assertThat(loaded.findings.map { it.ruleCode }).containsExactly("A", "B")
        assertThat(loaded.findings.all { it.scanId == id }).isTrue()
    }

    @Test fun recentIsOrderedNewestFirstAndLimited() = runTest {
        val dao = db.scanHistoryDao()
        (1..8).forEach { dao.insertScan(scan(it * 1000L)) }
        val recent = dao.observeRecent(5).first()
        assertThat(recent).hasSize(5)
        assertThat(recent.first().scannedAt).isEqualTo(8000L)
    }

    @Test fun deletingAScanCascadesToFindings() = runTest {
        val dao = db.scanHistoryDao()
        val id = dao.insertScanWithFindings(scan(1), listOf(finding("A")))
        dao.delete(id)
        assertThat(dao.findingsFor(id)).isEmpty()
    }

    @Test fun retentionDeletesOnlyOldScans() = runTest {
        val dao = db.scanHistoryDao()
        dao.insertScan(scan(100))
        dao.insertScan(scan(5000))
        assertThat(dao.deleteOlderThan(1000)).isEqualTo(1)
        assertThat(dao.observeAll().first().map { it.scannedAt }).containsExactly(5000L)
        assertThat(dao.observeCountSince(0).first()).isEqualTo(1)
    }

    @Test fun ruleSeedingKeepsUserChoices() = runTest {
        val dao = db.securityRuleDao()
        dao.insertMissing(DefaultSmsRules.rules.map { it.toEntity() })
        val code = DefaultSmsRules.rules.first().ruleCode
        dao.setEnabled(code, false)
        dao.insertMissing(DefaultSmsRules.rules.map { it.toEntity() })
        assertThat(dao.count()).isEqualTo(DefaultSmsRules.rules.size)
        assertThat(dao.enabled().map { it.ruleCode }).doesNotContain(code)
        assertThat(dao.observeAll().first().mapNotNull { it.toRule() }).hasSize(DefaultSmsRules.rules.size)
    }
}
