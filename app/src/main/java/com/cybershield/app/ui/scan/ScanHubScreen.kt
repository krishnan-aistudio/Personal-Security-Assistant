package com.cybershield.app.ui.scan

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Inbox
import androidx.compose.material.icons.rounded.Sms
import androidx.compose.runtime.Composable
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.InfoBanner
import com.cybershield.app.ui.components.SectionHeader

@Composable
fun ScanHubScreen(
    onScanLink: () -> Unit,
    onCheckSms: () -> Unit,
    onOpenSmsInbox: () -> Unit,
    onScanQr: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenApkShield: () -> Unit,
    onOpenWebShield: () -> Unit,
    onOpenAppFirewall: () -> Unit,
    onOpenOnlineTools: () -> Unit,
) {
    CsScreen(title = "Scan") {
        item {
            InfoBanner(
                "Scans run on your phone. Optional online checks run only if you turn them on.",
                icon = Icons.Rounded.CloudOff,
            )
        }
        item { SectionHeader("What would you like to check?") }
        item {
            CsListItem(
                "Scan a link",
                subtitle = "Paste a web address to look for phishing signs before you open it.",
                icon = Icons.Rounded.Link,
                onClick = onScanLink,
            )
        }
        item {
            CsListItem(
                "Check an SMS",
                subtitle = "Paste a suspicious message to detect KYC, OTP, prize and payment scams.",
                icon = Icons.Rounded.Sms,
                onClick = onCheckSms,
            )
        }
        item {
            CsListItem(
                "Sort my SMS inbox",
                subtitle = "Read the messages on this phone and sort them into scams, OTPs, bank alerts, promotions and personal.",
                icon = Icons.Rounded.Inbox,
                onClick = onOpenSmsInbox,
            )
        }
        item {
            CsListItem(
                "Scan a QR code",
                subtitle = "Use your camera or a screenshot to see the destination first.",
                icon = Icons.Rounded.QrCodeScanner,
                onClick = onScanQr,
            )
        }
        item { SectionHeader("Protection") }
        item {
            CsListItem(
                "Scam app shield",
                subtitle = "Check an .apk file before installing it, and find fake or predatory-loan apps already installed.",
                icon = Icons.Rounded.Android,
                onClick = onOpenApkShield,
            )
        }
        item {
            CsListItem(
                "Web shield",
                subtitle = "Block scam and tracker websites in every app with a local VPN that stays on your phone.",
                icon = Icons.Rounded.Shield,
                onClick = onOpenWebShield,
            )
        }
        item {
            CsListItem(
                "App firewall",
                subtitle = "Switch off internet for any app you choose, on Wi-Fi and mobile data.",
                icon = Icons.Rounded.Block,
                onClick = onOpenAppFirewall,
            )
        }
        item { SectionHeader("More") }
        item {
            CsListItem(
                "Online tools",
                subtitle = "Password and e-mail breach checks, scam numbers, Wi-Fi safety, scam alerts.",
                icon = Icons.Rounded.Public,
                onClick = onOpenOnlineTools,
            )
        }
        item {
            CsListItem(
                "Scan history",
                subtitle = "Review past results. Only redacted summaries are stored.",
                icon = Icons.Rounded.History,
                onClick = onOpenHistory,
            )
        }
        item {
            InfoBanner(
                "Tip: in any app, use Share or select text and choose \"Check with CyberShield\".",
                icon = Icons.Rounded.Share,
            )
        }
    }
}
