package com.cybershield.app.data

import android.content.Context
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.cybershield.app.data.local.CyberShieldDatabase
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.data.repository.Clock
import com.cybershield.app.data.repository.ScanHistoryRepositoryImpl
import com.cybershield.domain.engine.scoring.DefaultRiskScoringEngine
import com.cybershield.domain.engine.url.DefaultUrlAnalyzer
import com.cybershield.domain.repository.InputHasher
import com.cybershield.domain.usecase.ScanSmsUseCase
import com.cybershield.domain.usecase.ScanUrlUseCase
import com.cybershield.domain.engine.sms.RuleBasedSmsAnalyzer
import com.cybershield.domain.engine.sms.DefaultSmsRules
import com.cybershield.domain.engine.sms.SmsDetectionRule
import com.cybershield.domain.repository.SecurityRuleRepository
import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File

/** Verifies that sensitive content never reaches the database. */
@RunWith(RobolectricTestRunner::class)
class ScanHistoryRepositoryTest {

    private lateinit var db: CyberShieldDatabase
    private lateinit var prefs: UserPreferencesRepository
    private lateinit var repo: ScanHistoryRepositoryImpl
    private val dispatcher = UnconfinedTestDispatcher()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val fakeHasher = object : InputHasher {
        override fun hash(input: String) = "h" + input.hashCode()
    }
    private val rules = object : SecurityRuleRepository {
        override fun observeSmsRules() = flowOf(DefaultSmsRules.rules)
        override suspend fun enabledSmsRules(): List<SmsDetectionRule> = DefaultSmsRules.rules
        override suspend fun setEnabled(ruleCode: String, enabled: Boolean) = Unit
        override suspend fun resetToDefaults() = Unit
    }

    @Before fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, CyberShieldDatabase::class.java).allowMainThreadQueries().build()
        val file = File(context.filesDir, "test_${System.nanoTime()}.preferences_pb")
        prefs = UserPreferencesRepository(PreferenceDataStoreFactory.create(scope = scope) { file })
        repo = ScanHistoryRepositoryImpl(db.scanHistoryDao(), fakeHasher, prefs, dispatcher, Clock { 42L })
    }

    @After fun tearDown() = db.close()

    @Test fun urlQueryValuesAreNotStored() = runTest(dispatcher) {
        val scoring = DefaultRiskScoringEngine()
        val useCase = ScanUrlUseCase(DefaultUrlAnalyzer(scoring), repo)
        val outcome = useCase("https://bank.example/reset?token=SECRET123&otp=987654")
        val stored = repo.get(outcome.historyId!!)!!
        assertThat(stored.resultSummary).doesNotContain("SECRET123")
        assertThat(stored.resultSummary).doesNotContain("987654")
        assertThat(stored.inputHash).isNotEmpty()
    }

    @Test fun smsTextIsNeverStored() = runTest(dispatcher) {
        val scoring = DefaultRiskScoringEngine()
        val url = DefaultUrlAnalyzer(scoring)
        val useCase = ScanSmsUseCase(RuleBasedSmsAnalyzer(url, scoring), rules, repo)
        val message = "Dear customer your KYC is pending, share OTP 482913 with our agent at http://kyc-help.top"
        val outcome = useCase(message)
        val stored = repo.get(outcome.historyId!!)!!
        assertThat(stored.resultSummary).doesNotContain("482913")
        assertThat(stored.resultSummary).doesNotContain("Dear customer")
        stored.findings.forEach { assertThat(it.description).doesNotContain("482913") }
        assertThat(stored.findings.all { it.evidence == null }).isTrue()
    }

    @Test fun nothingIsStoredWhenHistoryIsOff() = runTest(dispatcher) {
        prefs.setSaveHistory(false)
        val useCase = ScanUrlUseCase(DefaultUrlAnalyzer(DefaultRiskScoringEngine()), repo)
        val outcome = useCase("http://203.0.113.5/login")
        assertThat(outcome.historyId).isNull()
        assertThat(repo.observeAll().first()).isEmpty()
    }
}
