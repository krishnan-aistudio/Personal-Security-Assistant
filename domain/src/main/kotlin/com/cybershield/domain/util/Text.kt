package com.cybershield.domain.util

private val URL_REGEX = Regex(
    """(?i)\b((?:https?://|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+(?:com|in|net|org|info|xyz|top|ly|co|me|io|link|click|site|online|live|app|biz|cc|tk|gq|ml|ga|cf|shop|store|vip|icu|cyou|buzz|sbs|rest|work|loan|zip|mov)(?:/[^\s<>"']*)?)""",
)

/** Extracts candidate links from free text such as an SMS or QR payload. */
fun extractUrls(text: String): List<String> =
    URL_REGEX.findAll(text)
        .map { it.value.trimEnd('.', ',', ')', ']', '!', '?', ';', ':', '\'', '"') }
        .filter { it.length >= 4 }
        .distinct()
        .toList()
