package com.cybershield.domain

import com.cybershield.domain.engine.qr.DefaultQrAnalyzer
import com.cybershield.domain.engine.scoring.DefaultRiskScoringEngine
import com.cybershield.domain.engine.sms.RuleBasedSmsAnalyzer
import com.cybershield.domain.engine.url.DefaultUrlAnalyzer
import com.cybershield.domain.engine.url.InMemoryDomainBlocklist

/** Shared engine wiring for tests, mirroring the production dependency graph. */
object TestEngines {
    val scoring = DefaultRiskScoringEngine()
    val blocklist = InMemoryDomainBlocklist(listOf("evil-phish.example", "malware-download.test"))
    val url = DefaultUrlAnalyzer(scoring, blocklist)
    val sms = RuleBasedSmsAnalyzer(url, scoring)
    val qr = DefaultQrAnalyzer(url, scoring)
}
