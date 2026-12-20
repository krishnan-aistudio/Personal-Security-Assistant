package com.cybershield.app.ui

import android.net.Uri
import androidx.lifecycle.ViewModel
import com.cybershield.app.apkshield.PendingApkHolder
import com.cybershield.app.ui.navigation.ApkShieldRoute
import androidx.lifecycle.viewModelScope
import com.cybershield.app.data.platform.SharedInputHolder
import com.cybershield.app.data.prefs.UserPreferencesRepository
import com.cybershield.app.ui.navigation.SmsScanRoute
import com.cybershield.app.ui.navigation.UrlScanRoute
import com.cybershield.app.ui.theme.ThemeMode
import com.cybershield.domain.engine.url.UrlParser
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

data class MainUiState(
    val loading: Boolean = true,
    val onboardingCompleted: Boolean = false,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
)

@HiltViewModel
class MainViewModel @Inject constructor(
    private val preferences: UserPreferencesRepository,
    private val sharedInput: SharedInputHolder,
    private val pendingApk: PendingApkHolder,
) : ViewModel() {

    val uiState: StateFlow<MainUiState> = preferences.preferences
        .map { MainUiState(loading = false, onboardingCompleted = it.onboardingCompleted, themeMode = it.themeMode) }
        .stateIn(viewModelScope, SharingStarted.Eagerly, MainUiState())

    private val _navigation = Channel<Any>(Channel.BUFFERED)
    /** One-off navigation requests, e.g. after text was shared to the app. */
    val navigation = _navigation.receiveAsFlow()

    fun onSharedText(text: String) {
        sharedInput.put(text)
        val trimmed = text.trim()
        val looksLikeSingleLink = trimmed.none { it.isWhitespace() } &&
            UrlParser.parse(trimmed) !is UrlParser.ParseResult.Invalid
        viewModelScope.launch { _navigation.send(if (looksLikeSingleLink) UrlScanRoute else SmsScanRoute) }
    }

    /** An APK file opened or shared from another app goes straight to the scam app shield. */
    fun onSharedApk(uri: Uri) {
        pendingApk.put(uri)
        viewModelScope.launch { _navigation.send(ApkShieldRoute) }
    }

    fun openRoute(route: Any) {
        viewModelScope.launch { _navigation.send(route) }
    }

    fun completeOnboarding() {
        viewModelScope.launch { preferences.setOnboardingCompleted() }
    }
}
