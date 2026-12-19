package com.cybershield.domain.engine.url

/** Reference data used by [DefaultUrlAnalyzer]. Kept separate so it can be reviewed and updated easily. */
object UrlRuleData {

    /** Brand keyword -> registrable domains that legitimately belong to the brand. */
    val BRANDS: Map<String, Set<String>> = mapOf(
        "paypal" to setOf("paypal.com", "paypal.me"),
        "amazon" to setOf("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com", "amazonpay.in"),
        "google" to setOf("google.com", "google.co.in", "googleapis.com", "gstatic.com", "youtube.com", "goo.gl", "g.co"),
        "apple" to setOf("apple.com", "icloud.com"),
        "icloud" to setOf("icloud.com", "apple.com"),
        "microsoft" to setOf("microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"),
        "outlook" to setOf("outlook.com", "live.com", "office.com", "microsoft.com"),
        "netflix" to setOf("netflix.com"),
        "facebook" to setOf("facebook.com", "fb.com", "fb.me"),
        "instagram" to setOf("instagram.com"),
        "whatsapp" to setOf("whatsapp.com", "whatsapp.net", "wa.me"),
        "telegram" to setOf("telegram.org", "t.me"),
        "sbi" to setOf("sbi.co.in", "onlinesbi.sbi", "sbi", "sbicard.com", "sbilife.co.in", "onlinesbi.com"),
        "onlinesbi" to setOf("onlinesbi.sbi", "onlinesbi.com", "sbi.co.in"),
        "hdfc" to setOf("hdfcbank.com", "hdfc.com", "hdfclife.com", "hdfcergo.com"),
        "icici" to setOf("icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"),
        "axisbank" to setOf("axisbank.com", "axis.bank.in"),
        "kotak" to setOf("kotak.com", "kotakbank.com", "kotaksecurities.com"),
        "paytm" to setOf("paytm.com", "paytmbank.com", "paytm.in"),
        "phonepe" to setOf("phonepe.com"),
        "gpay" to setOf("google.com", "pay.google.com"),
        "bhim" to setOf("bhimupi.org.in", "npci.org.in"),
        "npci" to setOf("npci.org.in"),
        "flipkart" to setOf("flipkart.com"),
        "irctc" to setOf("irctc.co.in"),
        "incometax" to setOf("incometax.gov.in"),
        "epfo" to setOf("epfindia.gov.in"),
        "uidai" to setOf("uidai.gov.in"),
        "aadhaar" to setOf("uidai.gov.in", "myaadhaar.uidai.gov.in"),
        "indiapost" to setOf("indiapost.gov.in"),
        "fedex" to setOf("fedex.com"),
        "dhl" to setOf("dhl.com", "dhl.de"),
        "bluedart" to setOf("bluedart.com"),
        "linkedin" to setOf("linkedin.com", "lnkd.in"),
        "dropbox" to setOf("dropbox.com"),
        "binance" to setOf("binance.com"),
        "coinbase" to setOf("coinbase.com"),
    )

    /** Short brand names that must match a whole label token to avoid false positives. */
    val SHORT_BRAND_MAX_LENGTH = 4

    val URL_SHORTENERS = setOf(
        "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "cutt.ly", "rb.gy", "ow.ly",
        "buff.ly", "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "t.ly", "shorte.st", "adf.ly", "bl.ink",
        "lnkd.in", "qr.ae", "surl.li", "u.to", "clck.ru", "tinu.be", "x.gd", "short.gy", "urlz.fr", "rb.gy",
        "kutt.it", "1url.com", "bit.do", "soo.gd", "shorturl.asia", "shrtco.de",
    )

    /** TLDs that are frequently abused because they are free or very cheap. Not malicious by themselves. */
    val SUSPICIOUS_TLDS = setOf(
        "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work", "rest",
        "loan", "icu", "cyou", "buzz", "sbs", "cfd", "monster", "quest", "bond", "support", "live", "rest",
        "fit", "win", "bid", "party", "review", "stream", "download", "racing", "date", "faith", "cricket",
    )

    val PHISHING_KEYWORDS = listOf(
        "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "kyc",
        "banking", "netbanking", "wallet", "unlock", "suspend", "suspended", "confirm", "reward", "refund",
        "claim", "prize", "bonus", "gift", "free", "otp", "password", "reactivate", "blocked", "authenticate",
    )

    val REDIRECT_PARAMETER_KEYS = setOf(
        "url", "redirect", "redirect_uri", "redirect_url", "redirecturl", "redir", "next", "return", "returnurl",
        "return_url", "return_to", "continue", "dest", "destination", "target", "goto", "out", "link", "u", "r",
        "q", "forward", "to",
    )

    val SENSITIVE_PARAMETER_KEYS = setOf(
        "password", "pass", "passwd", "pwd", "pin", "mpin", "upipin", "otp", "cvv", "cvc", "card", "cardnumber",
        "card_number", "ccnum", "aadhaar", "aadhar", "pan", "ssn", "token", "access_token", "id_token", "auth",
        "session", "sessionid", "sid", "apikey", "api_key", "secret", "account", "accountno", "acc", "ifsc",
    )

    val RISKY_FILE_EXTENSIONS = setOf("apk", "xapk", "apks", "exe", "scr", "bat", "msi", "jar", "vbs", "js", "ps1")

    val DANGEROUS_SCHEMES = mapOf(
        "javascript" to "This link runs code instead of opening a web page.",
        "vbscript" to "This link runs code instead of opening a web page.",
        "data" to "This link contains an embedded page that can imitate a real website.",
        "file" to "This link tries to open a file stored on your device.",
        "content" to "This link tries to open data stored on your device.",
        "intent" to "This link tries to launch an app directly on your phone.",
    )

    /** Characters from other scripts that look like Latin letters. */
    val CONFUSABLES: Map<Char, Char> = mapOf(
        'а' to 'a', 'е' to 'e', 'о' to 'o', 'р' to 'p', 'с' to 'c', 'х' to 'x', 'у' to 'y', 'і' to 'i',
        'ј' to 'j', 'ѕ' to 's', 'ԁ' to 'd', 'ӏ' to 'l', 'һ' to 'h', 'ԛ' to 'q', 'ԝ' to 'w', 'ɡ' to 'g',
        'α' to 'a', 'ο' to 'o', 'ν' to 'v', 'τ' to 't', 'ι' to 'i', 'κ' to 'k', 'ρ' to 'p', 'ϲ' to 'c',
        'ⅼ' to 'l', 'ı' to 'i', 'ɩ' to 'i', 'ǀ' to 'l', 'ꮃ' to 'w', 'ᴠ' to 'v', 'ս' to 'u', 'ց' to 'g',
    )

    /** Digit / symbol substitutions used in look-alike domains. */
    val LEET: Map<Char, Char> = mapOf('0' to 'o', '1' to 'l', '3' to 'e', '4' to 'a', '5' to 's', '7' to 't', '8' to 'b', '9' to 'g')
}
