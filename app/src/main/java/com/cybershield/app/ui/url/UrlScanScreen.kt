package com.cybershield.app.ui.url

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.TouchApp
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.CsTextField
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.theme.Spacing

@Composable
fun UrlScanScreen(
    onBack: () -> Unit,
    onResult: (String) -> Unit,
    viewModel: UrlScanViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    LaunchedEffect(viewModel) { viewModel.results.collect(onResult) }

    CsScreen(title = "Scan a link", onBack = onBack) {
        item {
            Text(
                "Paste a link from a message, email or website. CyberShield checks it on your phone without opening it.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        item {
            CsTextField(
                value = state.input,
                onValueChange = viewModel::onInputChange,
                label = "Link to check",
                placeholder = "https://example.com",
                leadingIcon = Icons.Rounded.Link,
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Search,
                onImeAction = viewModel::scan,
                errorMessage = state.error,
            )
        }
        item {
            CsPrimaryButton(
                text = if (state.scanning) "Checking…" else "Check link",
                onClick = viewModel::scan,
                icon = Icons.Rounded.Search,
                loading = state.scanning,
            )
        }
        item {
            CsCard {
                Column(verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                    Text("What CyberShield looks for", style = MaterialTheme.typography.titleSmall)
                    listOf(
                        "Fake brand names and look-alike letters (paypa1, аpple)",
                        "Raw IP addresses, hidden @ tricks and long subdomain chains",
                        "Link shorteners that hide the destination",
                        "Missing HTTPS, app downloads and sensitive data in the link",
                        "Domains on CyberShield's offline blocklist",
                    ).forEach {
                        Text("• $it", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item {
            InfoBanner(
                "Offline scanning cannot detect newly reported threats. A low score is not a guarantee that a site is safe.",
                icon = Icons.Rounded.CloudOff,
            )
        }
        item {
            InfoBanner(
                "CyberShield never opens links automatically. You decide after seeing the result.",
                icon = Icons.Rounded.TouchApp,
            )
        }
    }
}
