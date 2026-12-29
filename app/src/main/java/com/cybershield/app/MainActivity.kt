package com.cybershield.app

import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import com.cybershield.app.apkshield.ApkInspector
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.shield.WebShieldMonitor
import com.cybershield.app.shield.WebShieldVpnService
import com.cybershield.domain.engine.firewall.AppFirewall
import com.cybershield.domain.engine.firewall.TunnelPlan
import kotlinx.coroutines.launch
import javax.inject.Inject
import com.cybershield.app.data.online.AlertNotifier
import com.cybershield.app.ui.CyberShieldRoot
import com.cybershield.app.ui.navigation.ScamAlertsRoute
import com.cybershield.app.ui.navigation.WebShieldRoute
import com.cybershield.app.shield.TrackerPromptNotifier
import com.cybershield.app.ui.MainViewModel
import com.cybershield.app.ui.theme.CyberShieldTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()
    @Inject lateinit var preferences: UserPreferencesRepository
    @Inject lateinit var monitor: WebShieldMonitor

    override fun onCreate(savedInstanceState: Bundle?) {
        val splash = installSplashScreen()
        super.onCreate(savedInstanceState)
        splash.setKeepOnScreenCondition { viewModel.uiState.value.loading }
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            handleIncoming(intent)
            restoreWebShield()
        }

        setContent {
            val state = viewModel.uiState.collectAsStateWithLifecycle().value
            CyberShieldTheme(themeMode = state.themeMode) {
                if (!state.loading) CyberShieldRoot(state = state, viewModel = viewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncoming(intent)
    }

    /** Text shared from other apps (share sheet or text selection menu) goes to the matching scanner. */
    private fun handleIncoming(intent: Intent?) {
        apkFrom(intent)?.let {
            viewModel.onSharedApk(it)
            return
        }
        val text = when (intent?.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            else -> null
        }
        if (!text.isNullOrBlank()) viewModel.onSharedText(text)
        if (intent?.getBooleanExtra(AlertNotifier.EXTRA_OPEN_ALERTS, false) == true) viewModel.openRoute(ScamAlertsRoute)
        if (intent?.getBooleanExtra(TrackerPromptNotifier.EXTRA_OPEN_WEB_SHIELD, false) == true) viewModel.openRoute(WebShieldRoute)
    }

    /** An .apk opened ("Open with CyberShield") or shared from another app, e.g. a WhatsApp attachment. */
    private fun apkFrom(intent: Intent?): Uri? = when (intent?.action) {
        Intent.ACTION_VIEW -> intent.data?.takeIf { intent.type == ApkInspector.APK_MIME || it.path?.endsWith(".apk", true) == true }
        Intent.ACTION_SEND -> intent.takeIf { it.type == ApkInspector.APK_MIME }?.let {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                it.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                it.getParcelableExtra(Intent.EXTRA_STREAM)
            }
        }
        else -> null
    }

    /** Brings the web shield or app firewall back after the app was closed or updated, if the user had it on. */
    private fun restoreWebShield() {
        lifecycleScope.launch {
            val prefs = preferences.current()
            val wanted = AppFirewall.plan(prefs.webShieldWanted, prefs.firewallEnabled, prefs.firewallBlockedApps, packageName) != TunnelPlan.Off
            if (wanted && !monitor.status.value.running && VpnService.prepare(this@MainActivity) == null) {
                WebShieldVpnService.start(this@MainActivity)
            }
        }
    }
}
