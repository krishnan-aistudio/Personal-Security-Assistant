package com.cybershield.domain.online

import java.security.MessageDigest

/**
 * k-anonymity password check (Have I Been Pwned "Pwned Passwords" range API).
 * Only the first five hex characters of the SHA-1 hash are sent; matching happens on the phone.
 */
object PasswordBreach {

    data class Query(val prefix: String, val suffix: String)

    fun query(password: String): Query {
        val hex = MessageDigest.getInstance("SHA-1").digest(password.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02X".format(it) }
        return Query(prefix = hex.take(5), suffix = hex.drop(5))
    }

    /** Parses a range response ("SUFFIX:COUNT" per line) and returns how often the password was seen. */
    fun timesSeen(rangeResponse: String, suffix: String): Int =
        rangeResponse.lineSequence()
            .map { it.trim() }
            .mapNotNull { line ->
                val parts = line.split(':')
                if (parts.size == 2 && parts[0].equals(suffix, ignoreCase = true)) parts[1].trim().toIntOrNull() else null
            }
            .firstOrNull() ?: 0 // padding entries have a count of 0
}
