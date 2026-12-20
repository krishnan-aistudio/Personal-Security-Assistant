package com.cybershield.app.di

import com.cybershield.app.data.platform.AssetDomainBlocklist
import com.cybershield.app.shield.AssetTrackerBlocklist
import com.cybershield.domain.engine.apk.ApkScamAnalyzer
import com.cybershield.domain.engine.apk.RuleBasedApkScamAnalyzer
import com.cybershield.domain.engine.dns.DnsFilter
import com.cybershield.domain.engine.checkup.SecurityCheckupCalculator
import com.cybershield.domain.engine.permission.DefaultPermissionAnalyzer
import com.cybershield.domain.engine.permission.PermissionAnalyzer
import com.cybershield.domain.engine.qr.DefaultQrAnalyzer
import com.cybershield.domain.engine.qr.QrAnalyzer
import com.cybershield.domain.engine.scoring.DefaultRiskScoringEngine
import com.cybershield.domain.engine.scoring.RiskScoringEngine
import com.cybershield.domain.engine.sms.RuleBasedSmsAnalyzer
import com.cybershield.domain.engine.sms.SmsAnalyzer
import com.cybershield.domain.engine.sms.SmsCategorizer
import com.cybershield.domain.engine.url.DefaultUrlAnalyzer
import com.cybershield.domain.engine.url.DomainBlocklist
import com.cybershield.domain.engine.url.UrlAnalyzer
import com.cybershield.domain.online.OnlineUrlEvaluator
import com.cybershield.domain.repository.ScanHistoryRepository
import com.cybershield.domain.repository.SecurityRuleRepository
import com.cybershield.domain.usecase.ScanQrUseCase
import com.cybershield.domain.usecase.ScanSmsUseCase
import com.cybershield.domain.usecase.ScanUrlUseCase
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

/** Wires the platform-independent security engines from the :domain module. */
@Module
@InstallIn(SingletonComponent::class)
object EngineModule {

    @Provides @Singleton
    fun riskScoringEngine(): RiskScoringEngine = DefaultRiskScoringEngine()

    @Provides @Singleton
    fun domainBlocklist(assetBlocklist: AssetDomainBlocklist): DomainBlocklist = assetBlocklist

    @Provides @Singleton
    fun urlAnalyzer(scoring: RiskScoringEngine, blocklist: DomainBlocklist): UrlAnalyzer =
        DefaultUrlAnalyzer(scoring, blocklist)

    @Provides @Singleton
    fun smsAnalyzer(urlAnalyzer: UrlAnalyzer, scoring: RiskScoringEngine): SmsAnalyzer =
        RuleBasedSmsAnalyzer(urlAnalyzer, scoring)

    @Provides @Singleton
    fun smsCategorizer(analyzer: SmsAnalyzer): SmsCategorizer = SmsCategorizer(analyzer)

    @Provides @Singleton
    fun qrAnalyzer(urlAnalyzer: UrlAnalyzer, scoring: RiskScoringEngine): QrAnalyzer =
        DefaultQrAnalyzer(urlAnalyzer, scoring)

    @Provides @Singleton
    fun onlineUrlEvaluator(urlAnalyzer: UrlAnalyzer, scoring: RiskScoringEngine): OnlineUrlEvaluator =
        OnlineUrlEvaluator(urlAnalyzer, scoring)

    @Provides @Singleton
    fun permissionAnalyzer(): PermissionAnalyzer = DefaultPermissionAnalyzer()

    @Provides @Singleton
    fun apkScamAnalyzer(): ApkScamAnalyzer = RuleBasedApkScamAnalyzer()

    @Provides @Singleton
    fun dnsFilter(scams: DomainBlocklist, trackers: AssetTrackerBlocklist): DnsFilter = DnsFilter(scams, trackers)

    @Provides @Singleton
    fun securityCheckupCalculator(): SecurityCheckupCalculator = SecurityCheckupCalculator()

    @Provides
    fun scanUrlUseCase(analyzer: UrlAnalyzer, history: ScanHistoryRepository) = ScanUrlUseCase(analyzer, history)

    @Provides
    fun scanSmsUseCase(analyzer: SmsAnalyzer, rules: SecurityRuleRepository, history: ScanHistoryRepository) =
        ScanSmsUseCase(analyzer, rules, history)

    @Provides
    fun scanQrUseCase(analyzer: QrAnalyzer, history: ScanHistoryRepository) = ScanQrUseCase(analyzer, history)
}
