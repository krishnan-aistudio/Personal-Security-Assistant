package com.cybershield.domain.engine.sms

import com.cybershield.domain.model.Severity

/** Scam families detected by the SMS engine. Titles and explanations are shown to users. */
enum class SmsRuleCategory(val title: String, val explanation: String) {
    BANK_IMPERSONATION(
        "Pretends to be your bank",
        "Banks never ask you to update details, unlock accounts or verify cards through links or phone numbers in an SMS.",
    ),
    KYC_UPDATE(
        "KYC update scam",
        "\"Update your KYC or your account will be blocked\" is one of the most common frauds. Banks and wallets complete KYC in their official app or branch.",
    ),
    FAKE_PAYMENT(
        "Fake payment or refund",
        "Messages saying money was credited, refunded or is pending often lead to fake UPI collect requests. Receiving money never needs your PIN.",
    ),
    OTP_REQUEST(
        "Asks for an OTP or PIN",
        "An OTP or PIN is the key to your account. No genuine bank, company or official will ever ask you to share it.",
    ),
    LOTTERY_PRIZE(
        "Lottery, prize or reward bait",
        "You cannot win a lottery or prize you never entered. These messages ask for a fee or your bank details.",
    ),
    URGENT_THREAT(
        "Urgent threat or deadline",
        "Scammers create panic (account blocked, power cut, legal action) so you act before thinking.",
    ),
    IMPERSONATION(
        "Impersonates an official organisation",
        "Messages claiming to be from the police, courier companies, electricity boards or tax departments are frequently fake.",
    ),
    JOB_OFFER(
        "Fake job or easy-money offer",
        "Part-time jobs that pay for likes, reviews or tasks usually end with a demand for a 'deposit' or 'registration fee'.",
    ),
    REMOTE_ACCESS(
        "Asks you to install an app",
        "Screen-sharing apps or app files (APK) sent by strangers let them see your OTPs and control your phone.",
    ),
    INVESTMENT(
        "Too-good-to-be-true investment",
        "Guaranteed or very high returns, crypto tips and trading groups are classic investment scams.",
    ),
    CALL_TO_ACTION(
        "Pressures you to click or call",
        "The message pushes you to tap a link or call an unknown number instead of using official channels.",
    ),
    PERSONAL_DATA(
        "Asks for personal or card details",
        "Requests for card numbers, CVV, Aadhaar, PAN or passwords over SMS are a strong sign of fraud.",
    ),
}

/** A configurable, deterministic SMS detection rule. Patterns are case-insensitive regular expressions. */
data class SmsDetectionRule(
    val ruleCode: String,
    val category: SmsRuleCategory,
    val pattern: String,
    val severity: Severity,
    val enabled: Boolean = true,
)

/** The rules CyberShield ships with. They are seeded into the database on first launch. */
object DefaultSmsRules {

    val rules: List<SmsDetectionRule> = listOf(
        // Bank impersonation
        rule("SMS_BANK_001", SmsRuleCategory.BANK_IMPERSONATION, """\b(dear\s+)?(sbi|hdfc|icici|axis|kotak|pnb|bob|canara|yes\s?bank|bank)\s+(customer|user|account\s?holder)\b""", Severity.LOW),
        rule("SMS_BANK_002", SmsRuleCategory.BANK_IMPERSONATION, """\b(your\s+)?(bank\s+)?(a/c|account|card|net\s?banking|debit\s+card|credit\s+card)\s+(has\s+been\s+|is\s+|will\s+be\s+)?(blocked|suspended|deactivated|locked|frozen|disabled|on\s+hold)""", Severity.HIGH),
        rule("SMS_BANK_003", SmsRuleCategory.BANK_IMPERSONATION, """\b(verify|validate|reactivate|unlock|re-?activate)\s+(your\s+)?(account|card|net\s?banking|yono|wallet)""", Severity.HIGH),
        rule("SMS_BANK_004", SmsRuleCategory.BANK_IMPERSONATION, """\breward\s+points?\b.{0,40}\b(expir|redeem|claim)""", Severity.MEDIUM),
        // KYC
        rule("SMS_KYC_001", SmsRuleCategory.KYC_UPDATE, """\b(e-?kyc|kyc)\b.{0,40}\b(update|pending|expired?|incomplete|verify|verification|suspend|block)""", Severity.HIGH),
        rule("SMS_KYC_002", SmsRuleCategory.KYC_UPDATE, """\b(pan|aadhaa?r)\b.{0,30}\b(link|update|not\s+linked|verify)\b.{0,40}\b(block|suspend|deactivat|click|today)""", Severity.HIGH),
        // Fake payment / refund
        rule("SMS_PAY_001", SmsRuleCategory.FAKE_PAYMENT, """\b(you\s+have\s+)?(received|credited|won|get)\s+(rs\.?|inr|₹)\s?[\d,]+.{0,60}\b(click|claim|accept|approve|scan|link)""", Severity.HIGH),
        rule("SMS_PAY_002", SmsRuleCategory.FAKE_PAYMENT, """\b(refund|cashback|payment)\b.{0,40}\b(pending|processed|initiated|failed)\b.{0,60}\b(click|link|enter|upi\s?pin|verify)""", Severity.HIGH),
        rule("SMS_PAY_003", SmsRuleCategory.FAKE_PAYMENT, """\b(enter|share|type)\s+(your\s+)?(upi\s?pin|m-?pin|atm\s?pin)\b.{0,40}\b(receive|get|accept)""", Severity.CRITICAL),
        rule("SMS_PAY_004", SmsRuleCategory.FAKE_PAYMENT, """\b(sent|transferred)\s+(by\s+mistake|wrongly|accidentally)\b""", Severity.MEDIUM),
        // OTP / PIN requests
        rule("SMS_OTP_001", SmsRuleCategory.OTP_REQUEST, """\b(share|send|tell|forward|provide|give|reply\s+with)\b.{0,30}\b(otp|one[\s-]time\s+password|verification\s+code|6[\s-]digit\s+code)""", Severity.HIGH),
        rule("SMS_OTP_002", SmsRuleCategory.OTP_REQUEST, """\b(otp|code)\b.{0,40}\b(to|with)\s+(our|the|this)\s+(agent|executive|officer|representative|number)""", Severity.CRITICAL),
        rule("SMS_OTP_003", SmsRuleCategory.OTP_REQUEST, """\b(share|send|tell|provide)\b.{0,20}\b(pin|cvv|password|mpin)\b""", Severity.CRITICAL),
        // Lottery / prize
        rule("SMS_LOT_001", SmsRuleCategory.LOTTERY_PRIZE, """\b(congratulations|congrats)\b.{0,60}\b(won|winner|selected|lucky|prize|reward|gift)""", Severity.HIGH),
        rule("SMS_LOT_002", SmsRuleCategory.LOTTERY_PRIZE, """\b(lottery|lucky\s+draw|jackpot|kbc|bumper\s+prize|scratch\s+card)\b""", Severity.HIGH),
        rule("SMS_LOT_003", SmsRuleCategory.LOTTERY_PRIZE, """\b(claim|collect)\s+(your\s+)?(prize|reward|gift|cash|amount|winnings)""", Severity.MEDIUM),
        rule("SMS_LOT_004", SmsRuleCategory.LOTTERY_PRIZE, """\b(processing|registration|delivery|tax|clearance)\s+(fee|charge|amount)\b""", Severity.MEDIUM),
        // Urgency / threats
        rule("SMS_URG_001", SmsRuleCategory.URGENT_THREAT, """\b(immediately|urgent(ly)?|within\s+\d+\s*(hours?|hrs?|minutes?|mins?)|today\s+itself|last\s+(date|chance|warning|reminder)|act\s+now)\b""", Severity.MEDIUM),
        rule("SMS_URG_002", SmsRuleCategory.URGENT_THREAT, """\b(electricity|power|connection)\b.{0,40}\b(disconnect|cut|discontinu)""", Severity.HIGH),
        rule("SMS_URG_003", SmsRuleCategory.URGENT_THREAT, """\b(legal\s+action|arrest|warrant|fir\b|penalty|court\s+notice|police\s+case)""", Severity.HIGH),
        rule("SMS_URG_004", SmsRuleCategory.URGENT_THREAT, """\b(sim|mobile\s+number|number)\b.{0,30}\b(will\s+be\s+)?(blocked|deactivated|suspended|disconnected)""", Severity.HIGH),
        // Impersonation
        rule("SMS_IMP_001", SmsRuleCategory.IMPERSONATION, """\b(fedex|dhl|blue\s?dart|india\s?post|courier|parcel|package|shipment)\b.{0,60}\b(held|pending|failed|undeliver|customs|address|re-?schedule|fee)""", Severity.HIGH),
        rule("SMS_IMP_002", SmsRuleCategory.IMPERSONATION, """\b(income\s+tax|it\s+department|cbi|customs|trai|rbi|cyber\s+cell|narcotics)\b""", Severity.MEDIUM),
        rule("SMS_IMP_003", SmsRuleCategory.IMPERSONATION, """\b(traffic\s+)?(e-?challan|challan)\b.{0,40}\b(pay|pending|due|click)""", Severity.MEDIUM),
        rule("SMS_IMP_004", SmsRuleCategory.IMPERSONATION, """\b(hi\s+(mum|mom|dad)|new\s+number|lost\s+my\s+phone)\b""", Severity.MEDIUM),
        // Job offers
        rule("SMS_JOB_001", SmsRuleCategory.JOB_OFFER, """\b(part[\s-]?time|work\s+from\s+home|home\s+based)\b.{0,60}\b(job|earn|income|salary)""", Severity.MEDIUM),
        rule("SMS_JOB_002", SmsRuleCategory.JOB_OFFER, """\b(earn|income\s+of|salary\s+of)\s+(rs\.?|inr|₹)?\s?[\d,]+\s*(\+\s*)?(per|/|a)\s*(day|daily|hour)""", Severity.HIGH),
        rule("SMS_JOB_003", SmsRuleCategory.JOB_OFFER, """\b(like|rate|review|subscribe)\b.{0,30}\b(youtube|videos?|hotels?|products?)\b.{0,30}\b(earn|paid|pay)""", Severity.HIGH),
        // Remote access / app install
        rule("SMS_APP_001", SmsRuleCategory.REMOTE_ACCESS, """\b(anydesk|teamviewer|quick\s?support|rustdesk|airdroid|screen\s?shar)""", Severity.CRITICAL),
        rule("SMS_APP_002", SmsRuleCategory.REMOTE_ACCESS, """\.apk\b|\b(download|install)\s+(this\s+|the\s+)?(app|apk|application)\b""", Severity.HIGH),
        // Investment
        rule("SMS_INV_001", SmsRuleCategory.INVESTMENT, """\b(guaranteed|assured|fixed)\s+(returns?|profit|income)""", Severity.HIGH),
        rule("SMS_INV_002", SmsRuleCategory.INVESTMENT, """\b(crypto|bitcoin|forex|stock\s+tips|trading\s+group|ipo\s+allotment)\b.{0,60}\b(profit|returns?|double|join)""", Severity.MEDIUM),
        rule("SMS_INV_003", SmsRuleCategory.INVESTMENT, """\b(double|triple)\s+your\s+(money|investment)""", Severity.HIGH),
        // Call to action
        rule("SMS_CTA_001", SmsRuleCategory.CALL_TO_ACTION, """\b(click|tap|visit|open)\s+(on\s+)?(the\s+|this\s+|below\s+)?(link|here|url)""", Severity.MEDIUM),
        rule("SMS_CTA_002", SmsRuleCategory.CALL_TO_ACTION, """\b(call|contact|whatsapp)\s+(us\s+|our\s+)?(at|on)?\s*(\+?91[\s-]?)?[6-9]\d{9}\b""", Severity.MEDIUM),
        // Personal data
        rule("SMS_PII_001", SmsRuleCategory.PERSONAL_DATA, """\b(card\s+number|cvv|expiry\s+date|date\s+of\s+birth|mother'?s\s+maiden|net\s?banking\s+password|login\s+id)\b""", Severity.HIGH),
    )

    private fun rule(code: String, category: SmsRuleCategory, pattern: String, severity: Severity) =
        SmsDetectionRule(code, category, pattern, severity)
}
