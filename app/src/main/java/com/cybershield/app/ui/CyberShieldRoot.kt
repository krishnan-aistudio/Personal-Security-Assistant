package com.cybershield.app.ui

import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteScaffold
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteScaffoldDefaults
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteType
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfo
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.navigation.NavDestination
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import com.cybershield.app.ui.about.AboutScreen
import com.cybershield.app.ui.about.PrivacyPolicyScreen
import com.cybershield.app.ui.apkshield.ApkShieldScreen
import com.cybershield.app.ui.navigation.ApkShieldRoute
import com.cybershield.app.ui.navigation.WebShieldRoute
import com.cybershield.app.ui.navigation.AppFirewallRoute
import com.cybershield.app.ui.firewall.AppFirewallScreen
import com.cybershield.app.ui.webshield.WebShieldScreen
import com.cybershield.app.ui.history.HistoryScreen
import com.cybershield.app.ui.home.HomeScreen
import com.cybershield.app.ui.learn.ArticleScreen
import com.cybershield.app.ui.learn.LearnScreen
import com.cybershield.app.ui.learn.SecurityTipsScreen
import com.cybershield.app.ui.navigation.AboutRoute
import com.cybershield.app.ui.navigation.AppPermissionDetailRoute
import com.cybershield.app.ui.navigation.ArticleRoute
import com.cybershield.app.ui.navigation.DetectionRulesRoute
import com.cybershield.app.ui.navigation.HistoryRoute
import com.cybershield.app.ui.navigation.HomeRoute
import com.cybershield.app.ui.navigation.LearnRoute
import com.cybershield.app.ui.navigation.OnboardingRoute
import com.cybershield.app.ui.navigation.PremiumRoute
import com.cybershield.app.ui.navigation.PrivacyPolicyRoute
import com.cybershield.app.ui.navigation.PrivacyRoute
import com.cybershield.app.ui.navigation.QrScanRoute
import com.cybershield.app.ui.navigation.ScanHubRoute
import com.cybershield.app.ui.navigation.ScanResultRoute
import com.cybershield.app.ui.navigation.SecurityTipsRoute
import com.cybershield.app.ui.navigation.SettingsRoute
import com.cybershield.app.ui.navigation.SmsInboxRoute
import com.cybershield.app.ui.navigation.SmsScanRoute
import com.cybershield.app.ui.navigation.TopLevelDestination
import com.cybershield.app.ui.navigation.UrlScanRoute
import com.cybershield.app.ui.navigation.BackupRoute
import com.cybershield.app.ui.navigation.EmailBreachRoute
import com.cybershield.app.ui.navigation.NumberCheckRoute
import com.cybershield.app.ui.navigation.OnlineSettingsRoute
import com.cybershield.app.ui.navigation.OnlineToolsRoute
import com.cybershield.app.ui.navigation.PasswordCheckRoute
import com.cybershield.app.ui.navigation.ScamAlertsRoute
import com.cybershield.app.ui.navigation.WifiCheckRoute
import com.cybershield.app.ui.online.BackupScreen
import com.cybershield.app.ui.online.EmailBreachScreen
import com.cybershield.app.ui.online.NumberCheckScreen
import com.cybershield.app.ui.online.OnlineSettingsScreen
import com.cybershield.app.ui.online.OnlineTool
import com.cybershield.app.ui.online.OnlineToolsScreen
import com.cybershield.app.ui.online.PasswordCheckScreen
import com.cybershield.app.ui.online.ScamAlertsScreen
import com.cybershield.app.ui.online.WifiCheckScreen
import com.cybershield.app.ui.onboarding.OnboardingScreen
import com.cybershield.app.ui.premium.PremiumScreen
import com.cybershield.app.ui.privacy.AppPermissionDetailScreen
import com.cybershield.app.ui.privacy.PrivacyScreen
import com.cybershield.app.ui.qr.QrScanScreen
import com.cybershield.app.ui.result.ScanResultScreen
import com.cybershield.app.ui.scan.ScanHubScreen
import com.cybershield.app.ui.settings.DetectionRulesScreen
import com.cybershield.app.ui.settings.SettingsScreen
import com.cybershield.app.ui.inbox.SmsInboxScreen
import com.cybershield.app.ui.sms.SmsScanScreen
import com.cybershield.app.ui.url.UrlScanScreen

/** App shell: adaptive navigation (bottom bar on phones, rail on tablets) around the nav graph. */
@Composable
fun CyberShieldRoot(state: MainUiState, viewModel: MainViewModel) {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val destination = backStackEntry?.destination
    val topLevel = TopLevelDestination.entries.firstOrNull { destination.isOn(it) }

    LaunchedEffect(Unit) {
        viewModel.navigation.collect { route -> navController.navigate(route) { launchSingleTop = true } }
    }

    val adaptiveType = NavigationSuiteScaffoldDefaults.calculateFromAdaptiveInfo(currentWindowAdaptiveInfo())
    NavigationSuiteScaffold(
        layoutType = if (topLevel != null) adaptiveType else NavigationSuiteType.None,
        navigationSuiteItems = {
            TopLevelDestination.entries.forEach { item ->
                val selected = destination.isOn(item)
                item(
                    selected = selected,
                    onClick = { navController.navigateToTopLevel(item) },
                    icon = { Icon(if (selected) item.selectedIcon else item.unselectedIcon, contentDescription = null) },
                    label = { Text(item.label, style = MaterialTheme.typography.labelMedium) },
                )
            }
        },
    ) {
        CyberShieldNavHost(
            navController = navController,
            startDestination = if (state.onboardingCompleted) HomeRoute else OnboardingRoute,
            onOnboardingDone = {
                viewModel.completeOnboarding()
                navController.navigate(HomeRoute) { popUpTo(OnboardingRoute) { inclusive = true } }
            },
        )
    }
}

private fun NavDestination?.isOn(item: TopLevelDestination): Boolean =
    this?.hierarchy?.any { it.hasRoute(item.routeClass) } == true

private fun NavHostController.navigateToTopLevel(item: TopLevelDestination) {
    navigate(item.route) {
        popUpTo(graph.findStartDestination().id) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }
}

@Composable
private fun CyberShieldNavHost(
    navController: NavHostController,
    startDestination: Any,
    onOnboardingDone: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val back: () -> Unit = { navController.popBackStack() }
    NavHost(
        navController = navController,
        startDestination = startDestination,
        modifier = modifier,
        enterTransition = { fadeIn(tween(220)) + slideIntoContainer(AnimatedContentTransitionScope.SlideDirection.Start, tween(260)) { it / 12 } },
        exitTransition = { fadeOut(tween(160)) },
        popEnterTransition = { fadeIn(tween(220)) },
        popExitTransition = { fadeOut(tween(160)) + slideOutOfContainer(AnimatedContentTransitionScope.SlideDirection.End, tween(260)) { it / 12 } },
    ) {
        composable<OnboardingRoute> { OnboardingScreen(onFinished = onOnboardingDone) }

        composable<HomeRoute> {
            HomeScreen(
                onScanLink = { navController.navigate(UrlScanRoute) },
                onCheckSms = { navController.navigate(SmsScanRoute) },
                onScanQr = { navController.navigate(QrScanRoute) },
                onCheckPermissions = { navController.navigateToTopLevel(TopLevelDestination.PRIVACY) },
                onOpenHistory = { navController.navigate(HistoryRoute) },
                onOpenHistoryItem = { navController.navigate(ScanResultRoute(historyId = it)) },
                onOpenTips = { navController.navigate(SecurityTipsRoute) },
                onOpenArticle = { navController.navigate(ArticleRoute(it)) },
                onOpenPremium = { navController.navigate(PremiumRoute) },
                onOpenSettings = { navController.navigate(SettingsRoute) },
                onOpenLearn = { navController.navigateToTopLevel(TopLevelDestination.LEARN) },
                onOpenOnlineTools = { navController.navigate(OnlineToolsRoute) },
            )
        }
        composable<ScanHubRoute> {
            ScanHubScreen(
                onScanLink = { navController.navigate(UrlScanRoute) },
                onCheckSms = { navController.navigate(SmsScanRoute) },
                onOpenSmsInbox = { navController.navigate(SmsInboxRoute) },
                onScanQr = { navController.navigate(QrScanRoute) },
                onOpenHistory = { navController.navigate(HistoryRoute) },
                onOpenApkShield = { navController.navigate(ApkShieldRoute) },
                onOpenWebShield = { navController.navigate(WebShieldRoute) },
                onOpenAppFirewall = { navController.navigate(AppFirewallRoute) },
                onOpenOnlineTools = { navController.navigate(OnlineToolsRoute) },
            )
        }
        composable<PrivacyRoute> {
            PrivacyScreen(
                onOpenApp = { navController.navigate(AppPermissionDetailRoute(it)) },
                onOpenPrivacyPolicy = { navController.navigate(PrivacyPolicyRoute) },
            )
        }
        composable<LearnRoute> {
            LearnScreen(
                onOpenArticle = { navController.navigate(ArticleRoute(it)) },
                onOpenTips = { navController.navigate(SecurityTipsRoute) },
            )
        }

        composable<UrlScanRoute> {
            UrlScanScreen(onBack = back, onResult = { navController.navigate(ScanResultRoute(resultKey = it)) })
        }
        composable<SmsScanRoute> {
            SmsScanScreen(
                onBack = back,
                onResult = { navController.navigate(ScanResultRoute(resultKey = it)) },
                onOpenPremium = { navController.navigate(PremiumRoute) },
            )
        }
        composable<SmsInboxRoute> {
            SmsInboxScreen(onBack = back, onOpenResult = { navController.navigate(ScanResultRoute(resultKey = it)) })
        }
        composable<QrScanRoute> {
            QrScanScreen(
                onBack = back,
                onResult = { key ->
                    navController.navigate(ScanResultRoute(resultKey = key)) { popUpTo<QrScanRoute> { inclusive = false } }
                },
            )
        }
        composable<ScanResultRoute> { entry ->
            val route = entry.toRoute<ScanResultRoute>()
            ScanResultScreen(
                onOpenOnlineSettings = { navController.navigate(OnlineSettingsRoute) },
                resultKey = route.resultKey,
                historyId = route.historyId.takeIf { it >= 0 },
                onBack = back,
                onOpenArticle = { navController.navigate(ArticleRoute(it)) },
                onScanAnother = { type -> navController.navigate(type) { popUpTo<ScanResultRoute> { inclusive = true } } },
            )
        }
        composable<HistoryRoute> {
            HistoryScreen(
                onBack = back,
                onOpenItem = { navController.navigate(ScanResultRoute(historyId = it)) },
                onOpenPremium = { navController.navigate(PremiumRoute) },
                onStartScan = { navController.navigateToTopLevel(TopLevelDestination.SCAN) },
            )
        }
        composable<AppPermissionDetailRoute> { entry ->
            AppPermissionDetailScreen(
                packageName = entry.toRoute<AppPermissionDetailRoute>().packageName,
                onBack = back,
                onOpenPremium = { navController.navigate(PremiumRoute) },
            )
        }
        composable<SecurityTipsRoute> {
            SecurityTipsScreen(onBack = back, onOpenArticle = { navController.navigate(ArticleRoute(it)) })
        }
        composable<ArticleRoute> { entry ->
            ArticleScreen(
                articleId = entry.toRoute<ArticleRoute>().articleId,
                onBack = back,
                onOpenArticle = { navController.navigate(ArticleRoute(it)) },
            )
        }
        composable<PremiumRoute> { PremiumScreen(onBack = back) }
        composable<SettingsRoute> {
            SettingsScreen(
                onBack = back,
                onOpenRules = { navController.navigate(DetectionRulesRoute) },
                onOpenPremium = { navController.navigate(PremiumRoute) },
                onOpenAbout = { navController.navigate(AboutRoute) },
                onOpenPrivacyPolicy = { navController.navigate(PrivacyPolicyRoute) },
                onOpenHistory = { navController.navigate(HistoryRoute) },
                onOpenOnline = { navController.navigate(OnlineSettingsRoute) },
            )
        }
        composable<DetectionRulesRoute> { DetectionRulesScreen(onBack = back, onOpenPremium = { navController.navigate(PremiumRoute) }) }
        composable<AboutRoute> { AboutScreen(onBack = back, onOpenPrivacyPolicy = { navController.navigate(PrivacyPolicyRoute) }) }
        composable<PrivacyPolicyRoute> { PrivacyPolicyScreen(onBack = back) }
        composable<ApkShieldRoute> { ApkShieldScreen(onBack = back) }
        composable<WebShieldRoute> { WebShieldScreen(onBack = back) }
        composable<AppFirewallRoute> { AppFirewallScreen(onBack = back) }

        val premium: () -> Unit = { navController.navigate(PremiumRoute) }
        composable<OnlineSettingsRoute> { OnlineSettingsScreen(onBack = back, onOpenPremium = premium) }
        composable<OnlineToolsRoute> {
            OnlineToolsScreen(
                onBack = back,
                onOpenTool = { tool ->
                    navController.navigate(
                        when (tool) {
                            OnlineTool.PASSWORD -> PasswordCheckRoute
                            OnlineTool.EMAIL -> EmailBreachRoute
                            OnlineTool.NUMBER -> NumberCheckRoute
                            OnlineTool.WIFI -> WifiCheckRoute
                            OnlineTool.ALERTS -> ScamAlertsRoute
                            OnlineTool.BACKUP -> BackupRoute
                        },
                    )
                },
                onOpenSettings = { navController.navigate(OnlineSettingsRoute) },
            )
        }
        composable<PasswordCheckRoute> { PasswordCheckScreen(onBack = back, onOpenPremium = premium) }
        composable<EmailBreachRoute> { EmailBreachScreen(onBack = back, onOpenPremium = premium) }
        composable<NumberCheckRoute> { NumberCheckScreen(onBack = back, onOpenPremium = premium) }
        composable<WifiCheckRoute> { WifiCheckScreen(onBack = back, onOpenPremium = premium) }
        composable<ScamAlertsRoute> { ScamAlertsScreen(onBack = back, onOpenPremium = premium) }
        composable<BackupRoute> { BackupScreen(onBack = back, onOpenPremium = premium) }
    }
}
