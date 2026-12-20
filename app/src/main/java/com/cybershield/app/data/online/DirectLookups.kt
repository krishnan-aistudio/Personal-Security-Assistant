package com.cybershield.app.data.online

import com.cybershield.domain.engine.url.DomainUtils
import com.cybershield.domain.online.OnlineResult
import com.cybershield.domain.online.PasswordBreach
import com.cybershield.domain.online.RedirectChain
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.net.URL
import java.time.OffsetDateTime
import javax.inject.Inject
import javax.inject.Singleton

/** Online checks the phone makes directly, with no CyberShield server involved. */
@Singleton
class DirectLookups @Inject constructor(
    private val http: HttpClient,
) {

    /**
     * Follows redirects one hop at a time with HEAD requests (falling back to GET without reading the
     * page), so the final destination is known without loading or running any page content.
     */
    suspend fun expandLink(url: String): OnlineResult<RedirectChain> {
        val hops = mutableListOf(url)
        var current = url
        try {
            repeat(MAX_HOPS) {
                if (!current.startsWith("https://", ignoreCase = true)) {
                    val reason = if (current.startsWith("http://", ignoreCase = true)) {
                        "The link uses unencrypted http://, so CyberShield did not contact it."
                    } else {
                        "The link opens an app or non-web address, so it was not followed."
                    }
                    return OnlineResult.Success(RedirectChain(hops, reason))
                }
                var response = http.request(current, method = "HEAD", followRedirects = false, readBody = false, timeoutMillis = 8_000)
                if (response.code == 405 || response.code == 403 || response.code == 501) {
                    response = http.request(current, method = "GET", followRedirects = false, readBody = false, timeoutMillis = 8_000)
                }
                val location = response.location
                if (response.code !in 300..399 || location.isNullOrBlank()) return OnlineResult.Success(RedirectChain(hops))
                current = runCatching { URL(URL(current), location).toString() }.getOrElse { location }
                hops += current
            }
            return OnlineResult.Success(RedirectChain(hops, "The link kept redirecting more than $MAX_HOPS times, so CyberShield stopped following it."))
        } catch (error: IOException) {
            return if (hops.size > 1) {
                OnlineResult.Success(RedirectChain(hops, "The last website in the chain did not respond."))
            } else {
                OnlineResult.Failure("The website did not respond.")
            }
        }
    }

    /** Registration date of a domain from public RDAP data (the successor of WHOIS). */
    suspend fun domainRegistration(host: String): OnlineResult<Long?> {
        if (DomainUtils.isIpAddress(host)) return OnlineResult.Success(null)
        val domain = registrableForRdap(host)
        return try {
            val response = http.request(
                "https://rdap.org/domain/$domain",
                headers = mapOf("Accept" to "application/rdap+json, application/json"),
                timeoutMillis = 10_000,
            )
            when (response.code) {
                200 -> OnlineResult.Success(parseRegistration(response.body))
                404 -> OnlineResult.Success(null)
                429 -> OnlineResult.RateLimited
                else -> OnlineResult.Failure("The registry did not answer (${response.code}).")
            }
        } catch (error: IOException) {
            OnlineResult.Failure("Could not reach the domain registry.")
        }
    }

    /** k-anonymity password lookup: only the first 5 characters of the SHA-1 hash are sent. */
    suspend fun passwordTimesSeen(password: String): OnlineResult<Int> {
        val query = PasswordBreach.query(password)
        return try {
            val response = http.request(
                "https://api.pwnedpasswords.com/range/${query.prefix}",
                headers = mapOf("Add-Padding" to "true", "Accept" to "text/plain"),
            )
            if (response.code == 200) OnlineResult.Success(PasswordBreach.timesSeen(response.body, query.suffix))
            else OnlineResult.Failure("The breach service returned an error (${response.code}).")
        } catch (error: IOException) {
            OnlineResult.Failure("Could not reach the breach service. Check your internet connection.")
        }
    }

    companion object {
        const val MAX_HOPS = 8

        /** The domain actually registered at a registry, e.g. login.example.co.in -> example.co.in. */
        fun registrableForRdap(host: String): String {
            val platform = DomainUtils.freeHostingPlatform(host)
            return platform ?: DomainUtils.registrableDomain(host)
        }

        fun parseRegistration(body: String): Long? = runCatching {
            val root = BackendClient.json.parseToJsonElement(body) as JsonObject
            val events = root["events"] as? JsonArray ?: return null
            events.firstNotNullOfOrNull { event ->
                val obj = event as? JsonObject ?: return@firstNotNullOfOrNull null
                val action = obj["eventAction"]?.jsonPrimitive?.contentOrNull
                val date = obj["eventDate"]?.jsonPrimitive?.contentOrNull
                if (action.equals("registration", ignoreCase = true) && date != null) {
                    OffsetDateTime.parse(date).toInstant().toEpochMilli()
                } else {
                    null
                }
            }
        }.getOrNull()
    }
}
