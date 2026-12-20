package com.cybershield.app.ui.onboarding

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.cybershield.app.ui.components.CsPrimaryButton
import com.cybershield.app.ui.components.CsTextButton
import com.cybershield.app.ui.components.IconBadge
import com.cybershield.app.ui.components.ShieldLogo
import com.cybershield.app.ui.theme.Spacing
import kotlinx.coroutines.launch

private data class OnboardingPage(
    val title: String,
    val body: String,
    val points: List<Pair<ImageVector, String>>,
)

private val pages = listOf(
    OnboardingPage(
        "Welcome to CyberShield",
        "Your personal security assistant for spotting scams before they cost you.",
        listOf(
            Icons.Rounded.Link to "Check links before you open them",
            Icons.Rounded.Sms to "Spot fake bank, KYC and prize messages",
            Icons.Rounded.QrCodeScanner to "See where a QR code leads first",
            Icons.Rounded.Lock to "Review which apps can use your camera, mic and location",
        ),
    ),
    OnboardingPage(
        "Private by design",
        "Scans happen on your phone. No account and no login. Online checks are optional and off until you turn them on.",
        listOf(
            Icons.Rounded.CloudOff to "Nothing goes online unless you choose to",
            Icons.Rounded.VisibilityOff to "Messages you check are never saved",
            Icons.Rounded.Lock to "History stores only redacted summaries",
        ),
    ),
    OnboardingPage(
        "Honest about limits",
        "CyberShield uses offline rules to find warning signs. It helps you decide; it cannot guarantee safety.",
        listOf(
            Icons.Rounded.Info to "Offline checks can't see new threats; optional online checks help",
            Icons.Rounded.Warning to "\"Low risk\" means no warning signs, not \"safe\"",
            Icons.Rounded.Lock to "A permission is not proof an app is harmful",
        ),
    ),
)

@Composable
fun OnboardingScreen(onFinished: () -> Unit) {
    val pagerState = rememberPagerState { pages.size }
    val scope = rememberCoroutineScope()
    val isLast = pagerState.currentPage == pages.lastIndex

    Box(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background).safeDrawingPadding(),
        contentAlignment = Alignment.TopCenter,
    ) {
        Column(Modifier.widthIn(max = Spacing.maxContentWidth).fillMaxSize().padding(Spacing.xl)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                ShieldLogo(size = 32.dp)
                Spacer(Modifier.width(Spacing.sm))
                Text("CyberShield", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                if (!isLast) CsTextButton("Skip", onClick = onFinished)
            }
            HorizontalPager(state = pagerState, modifier = Modifier.weight(1f)) { index ->
                PageContent(pages[index], showLogo = index == 0)
            }
            Row(Modifier.fillMaxWidth().padding(vertical = Spacing.lg), horizontalArrangement = Arrangement.Center) {
                repeat(pages.size) { index ->
                    val selected = index == pagerState.currentPage
                    val width by animateDpAsState(if (selected) 24.dp else 8.dp, label = "dot")
                    val color by animateColorAsState(
                        if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                        label = "dotColor",
                    )
                    Box(
                        Modifier.padding(horizontal = 4.dp).height(8.dp).width(width)
                            .clip(RoundedCornerShape(50)).background(color),
                    )
                }
            }
            CsPrimaryButton(
                text = if (isLast) "Get started" else "Next",
                icon = Icons.AutoMirrored.Rounded.ArrowForward,
                onClick = {
                    if (isLast) onFinished() else scope.launch { pagerState.animateScrollToPage(pagerState.currentPage + 1) }
                },
            )
        }
    }
}

@Composable
private fun PageContent(page: OnboardingPage, showLogo: Boolean) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = Spacing.xl),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(Spacing.lg),
    ) {
        if (showLogo) ShieldLogo(size = 96.dp) else IconBadge(page.points.first().first, size = 88.dp)
        Text(page.title, style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
        Text(
            page.body,
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(Spacing.sm))
        page.points.forEach { (icon, text) ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconBadge(icon, size = 40.dp)
                Spacer(Modifier.width(Spacing.md))
                Text(text, style = MaterialTheme.typography.bodyLarge)
            }
        }
        Spacer(Modifier.size(Spacing.sm))
    }
}
