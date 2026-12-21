package com.cybershield.app.ui.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.automirrored.outlined.MenuBook
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.ui.graphics.vector.ImageVector
import kotlinx.serialization.Serializable
import kotlin.reflect.KClass

// Type-safe navigation destinations.
@Serializable data object OnboardingRoute
@Serializable data object HomeRoute
@Serializable data object ScanHubRoute
@Serializable data object PrivacyRoute
@Serializable data object LearnRoute
@Serializable data object UrlScanRoute
@Serializable data object SmsScanRoute
@Serializable data object SmsInboxRoute
@Serializable data object QrScanRoute
/** Either a fresh in-memory result ([resultKey]) or a stored history entry ([historyId]). */
@Serializable data class ScanResultRoute(val resultKey: String? = null, val historyId: Long = -1L)
@Serializable data object HistoryRoute
@Serializable data class AppPermissionDetailRoute(val packageName: String)
@Serializable data object SecurityTipsRoute
@Serializable data class ArticleRoute(val articleId: String)
@Serializable data object PremiumRoute
@Serializable data object SettingsRoute
@Serializable data object DetectionRulesRoute
@Serializable data object AboutRoute
@Serializable data object PrivacyPolicyRoute
@Serializable data object ApkShieldRoute
@Serializable data object WebShieldRoute
@Serializable data object AppFirewallRoute
@Serializable data object OnlineSettingsRoute
@Serializable data object OnlineToolsRoute
@Serializable data object PasswordCheckRoute
@Serializable data object EmailBreachRoute
@Serializable data object NumberCheckRoute
@Serializable data object WifiCheckRoute
@Serializable data object ScamAlertsRoute
@Serializable data object BackupRoute

enum class TopLevelDestination(
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val route: Any,
    val routeClass: KClass<*>,
) {
    HOME("Home", Icons.Rounded.Home, Icons.Outlined.Home, HomeRoute, HomeRoute::class),
    SCAN("Scan", Icons.Rounded.QrCodeScanner, Icons.Outlined.QrCodeScanner, ScanHubRoute, ScanHubRoute::class),
    PRIVACY("Privacy", Icons.Rounded.Lock, Icons.Outlined.Lock, PrivacyRoute, PrivacyRoute::class),
    LEARN("Learn", Icons.AutoMirrored.Rounded.MenuBook, Icons.AutoMirrored.Outlined.MenuBook, LearnRoute, LearnRoute::class),
}
