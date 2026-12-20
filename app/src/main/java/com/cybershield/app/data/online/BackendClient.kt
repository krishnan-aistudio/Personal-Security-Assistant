package com.cybershield.app.data.online

import com.cybershield.app.BuildConfig
import com.cybershield.domain.online.OnlineResult
import com.cybershield.domain.online.ServerCapabilities
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.serializer
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Talks to the CyberShield server (server/ in this repository). The base URL comes from the build
 * (BACKEND_BASE_URL), so the server can live on Cloudflare Workers or on your own machine.
 */
@Singleton
class BackendClient @Inject constructor(
    private val http: HttpClient,
    private val settings: OnlineSettingsRepository,
) {
    val baseUrl: String = BuildConfig.BACKEND_BASE_URL.trimEnd('/')
    val isConfigured: Boolean get() = baseUrl.startsWith("https://") || baseUrl.startsWith("http://")

    @Volatile private var capabilitiesCache: Pair<Long, ServerCapabilities>? = null

    suspend fun capabilities(forceRefresh: Boolean = false): ServerCapabilities {
        if (!isConfigured) return ServerCapabilities.UNREACHABLE
        val cached = capabilitiesCache
        if (!forceRefresh && cached != null && System.currentTimeMillis() - cached.first < CAPABILITIES_TTL) return cached.second
        val result = when (val health = get<HealthDto>("/v1/health")) {
            is OnlineResult.Success -> health.value.features.let {
                ServerCapabilities(
                    reachable = true,
                    safeBrowsing = it.safeBrowsing,
                    urlhaus = it.urlhaus,
                    appReputation = it.appReputation,
                    emailBreach = it.emailBreach,
                    scamNumbers = it.scamNumbers,
                    scamAlerts = it.scamAlerts,
                    pushAlerts = it.pushAlerts,
                    aiAnalysis = it.aiAnalysis,
                    cloudBackup = it.cloudBackup,
                )
            }
            else -> ServerCapabilities.UNREACHABLE
        }
        if (result.reachable) capabilitiesCache = System.currentTimeMillis() to result
        return result
    }

    suspend inline fun <reified T> get(path: String, headers: Map<String, String> = emptyMap()): OnlineResult<T> =
        call(path, "GET", null, headers, serializer())

    suspend inline fun <reified B, reified T> post(path: String, body: B, headers: Map<String, String> = emptyMap()): OnlineResult<T> =
        call(path, "POST", json.encodeToString(serializer<B>(), body), headers, serializer())

    suspend inline fun <reified B, reified T> put(path: String, body: B, headers: Map<String, String> = emptyMap()): OnlineResult<T> =
        call(path, "PUT", json.encodeToString(serializer<B>(), body), headers, serializer())

    suspend inline fun <reified T> delete(path: String, headers: Map<String, String> = emptyMap()): OnlineResult<T> =
        call(path, "DELETE", null, headers, serializer())

    suspend fun <T> call(
        path: String,
        method: String,
        body: String?,
        headers: Map<String, String>,
        deserializer: kotlinx.serialization.DeserializationStrategy<T>,
    ): OnlineResult<T> {
        if (!isConfigured) return OnlineResult.NotConfigured
        return try {
            val response = http.request(
                url = baseUrl + path,
                method = method,
                body = body,
                headers = headers + ("X-Install-Id" to settings.installId()),
            )
            when (response.code) {
                in 200..299 -> OnlineResult.Success(json.decodeFromString(deserializer, response.body))
                429 -> OnlineResult.RateLimited
                503 -> if (response.body.contains("not_configured")) OnlineResult.NotConfigured else OnlineResult.Failure("The service is busy. Try again later.")
                401, 404 -> OnlineResult.Failure(if (response.code == 404) "Not found." else "Not authorised.")
                else -> OnlineResult.Failure("The server returned an error (${response.code}).")
            }
        } catch (error: IOException) {
            OnlineResult.Failure("Could not reach the server. Check your internet connection.")
        } catch (error: kotlinx.serialization.SerializationException) {
            OnlineResult.Failure("The server sent an unexpected response.")
        } catch (error: IllegalArgumentException) {
            OnlineResult.Failure("The server sent an unexpected response.")
        }
    }

    companion object {
        val json = Json { ignoreUnknownKeys = true; explicitNulls = false; encodeDefaults = true }
        private const val CAPABILITIES_TTL = 10 * 60 * 1000L
    }
}

// ---- Wire formats (see server/src/app.ts) -------------------------------------------------------

@Serializable data class HealthDto(val ok: Boolean = false, val features: FeaturesDto = FeaturesDto())

@Serializable data class FeaturesDto(
    val safeBrowsing: Boolean = false,
    val urlhaus: Boolean = false,
    val appReputation: Boolean = false,
    val emailBreach: Boolean = false,
    val scamNumbers: Boolean = false,
    val scamAlerts: Boolean = false,
    val pushAlerts: Boolean = false,
    val aiAnalysis: Boolean = false,
    val cloudBackup: Boolean = false,
)

@Serializable data class UrlReputationRequest(val hashPrefixes: List<String>, val host: String?)
@Serializable data class UrlReputationResponse(val safeBrowsing: SafeBrowsingDto = SafeBrowsingDto(), val urlhaus: UrlhausDto = UrlhausDto())
@Serializable data class SafeBrowsingDto(val available: Boolean = false, val matches: List<FullHashDto> = emptyList())
@Serializable data class FullHashDto(val fullHash: String, val threatTypes: List<String> = emptyList())
@Serializable data class UrlhausDto(val available: Boolean = false, val listed: Boolean = false, val tags: List<String> = emptyList())

@Serializable data class AppReputationRequest(val sha256: String)
@Serializable data class AppReputationResponse(
    val found: Boolean = false,
    val malicious: Int = 0,
    val suspicious: Int = 0,
    val harmless: Int = 0,
    val undetected: Int = 0,
    val lastAnalysisDate: Long? = null,
    val threatLabel: String? = null,
)

@Serializable data class EmailBreachRequest(val email: String)
@Serializable data class EmailBreachResponse(val breaches: List<BreachDto> = emptyList())
@Serializable data class BreachDto(val name: String, val title: String, val domain: String = "", val breachDate: String = "", val dataClasses: List<String> = emptyList())

@Serializable data class NumberLookupResponse(val reports: Int = 0, val categories: Map<String, Int> = emptyMap(), val lastReportedAt: Long? = null)
@Serializable data class NumberReportRequest(val numberHash: String, val category: String)
@Serializable data class OkResponse(val ok: Boolean = false)

@Serializable data class AlertsResponse(val alerts: List<AlertDto> = emptyList())
@Serializable data class AlertDto(val id: Long, val region: String, val title: String, val body: String, val severity: String = "warning", val link: String? = null, val createdAt: Long = 0)

@Serializable data class AiRequest(val text: String)
@Serializable data class AiResponse(val verdict: String, val confidence: String = "medium", val tactics: List<String> = emptyList(), val explanation: String = "", val advice: List<String> = emptyList())

@Serializable data class BackupUpload(val ciphertext: String)
@Serializable data class BackupUploadResponse(val ok: Boolean = false, val updatedAt: Long = 0)
@Serializable data class BackupDownload(val ciphertext: String, val updatedAt: Long = 0)
@Serializable data class BackupDeleteResponse(val deleted: Boolean = false)

