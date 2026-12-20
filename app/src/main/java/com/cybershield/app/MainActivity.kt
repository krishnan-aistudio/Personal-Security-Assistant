package com.cybershield.app

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.data.online.AlertNotifier
import com.cybershield.app.ui.CyberShieldRoot
import com.cybershield.app.ui.navigation.ScamAlertsRoute
import com.cybershield.app.ui.MainViewModel
import com.cybershield.app.ui.theme.CyberShieldTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        val splash = installSplashScreen()
        super.onCreate(savedInstanceState)
        splash.setKeepOnScreenCondition { viewModel.uiState.value.loading }
        enableEdgeToEdge()
        if (savedInstanceState == null) handleIncoming(intent)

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
        val text = when (intent?.action) {
            Intent.ACTION_SEND -> intent.getStringExtra(Intent.EXTRA_TEXT)
            Intent.ACTION_PROCESS_TEXT -> intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
            else -> null
        }
        if (!text.isNullOrBlank()) viewModel.onSharedText(text)
        if (intent?.getBooleanExtra(AlertNotifier.EXTRA_OPEN_ALERTS, false) == true) viewModel.openRoute(ScamAlertsRoute)
    }
}
