package com.cybershield.app.ui.about

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.cybershield.app.BuildConfig
import com.cybershield.app.ui.components.CsCard
import com.cybershield.app.ui.components.CsListItem
import com.cybershield.app.ui.components.CsScreen
import com.cybershield.app.ui.components.ShieldLogo
import com.cybershield.app.ui.theme.Spacing

@Composable
fun AboutScreen(onBack: () -> Unit, onOpenPrivacyPolicy: () -> Unit) {
    CsScreen(title = "About", onBack = onBack) {
        item {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(Spacing.sm)) {
                Spacer(Modifier.size(Spacing.lg))
                ShieldLogo(size = 88.dp)
                Text("CyberShield", style = MaterialTheme.typography.headlineMedium)
                Text("Your Personal Security Assistant", style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.size(Spacing.md))
            }
        }
        item {
            CsCard {
                Text("How CyberShield works", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.size(Spacing.sm))
                Text(
                    "CyberShield checks links, messages and QR codes with transparent, rule-based engines that run entirely on your phone. Optional online checks, which you turn on yourself, add live threat feeds, redirect and domain-age checks, breach checks and more. Each warning sign adds points to a 0–100 risk score: 0–24 low, 25–49 medium, 50–74 high and 75–100 very high.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item {
            CsCard {
                Text("Limitations", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.size(Spacing.sm))
                listOf(
                    "Offline rules cannot detect newly reported threats or brand-new scam wording. Online checks narrow this gap but cannot close it.",
                    "A low score means no warning signs matched. It is not a guarantee of safety.",
                    "The permission checker shows access, not intent. It cannot detect malware.",
                    "The security checkup only reflects the checks it lists.",
                ).forEach { Text("• $it", style = MaterialTheme.typography.bodyMedium) }
            }
        }
        item {
            CsCard {
                Text("Get help with fraud (India)", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.size(Spacing.sm))
                Text(
                    "If you lost money or shared banking details, call the National Cyber Crime Helpline 1930 or report at cybercrime.gov.in, and contact your bank immediately.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item { CsListItem("Privacy policy", icon = Icons.Rounded.Policy, onClick = onOpenPrivacyPolicy) }
        item {
            Text(
                "Open-source components: AndroidX, Jetpack Compose, Material 3, Hilt, Room, CameraX, Kotlin Coroutines and ML Kit Barcode Scanning.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

private data class PolicySection(val title: String, val body: String)

private val policy = listOf(
    PolicySection(
        "Summary",
        "CyberShield is designed to work without collecting personal data. There is no account and no login. All scanning works offline. Online protection is optional: every online feature is off until you turn it on in Settings > Online protection, and each one tells you exactly what it sends before you enable it.",
    ),
    PolicySection(
        "Optional online features",
        "Live threat feeds send anonymous 4-byte hash prefixes of a link and its domain name to the CyberShield server, which asks Google Safe Browsing and abuse.ch URLhaus; the link itself is never sent. Free phishing and malware lists download the public OpenPhish and Phishunt lists to the phone and match links there, and send only the website's domain name to the Quad9 and Cloudflare security DNS services. Link expansion contacts the websites in a redirect chain directly, without cookies and without loading pages. Domain age sends the domain name to rdap.org and the domain's registry. The password check sends only the first 5 characters of the password's SHA-1 hash to Have I Been Pwned. The e-mail breach check sends the address you type to the CyberShield server, which asks Have I Been Pwned and does not store it. App reputation sends a SHA-256 fingerprint of an app's installation file, which the server looks up in VirusTotal. Scam number lookup and reports send a one-way hash of the number or sender ID. Scam alerts send your chosen region code; when push alerts are set up the phone subscribes to a regional Firebase Cloud Messaging topic. The Wi-Fi check reads the network's security type and resolves public test names. AI analysis, which you start yourself for each message, sends the message with numbers, links, e-mail addresses and UPI IDs removed on the phone first; the server forwards it to Anthropic's Claude and does not store it. Encrypted backup uploads data encrypted on the phone with a key derived from your recovery code; the server cannot read it.",
    ),
    PolicySection(
        "What the server keeps",
        "The CyberShield server keeps: short-lived caches of threat-feed and VirusTotal answers keyed by hashes or domains; daily request counters per random install ID to prevent abuse; scam-number reports as number hashes with a hashed install ID and a category; regional scam alerts; and encrypted backups. It keeps no message text, links, e-mail addresses, phone numbers, IP address logs or device identifiers. You can reset the random install ID or turn every online feature off in Settings.",
    ),
    PolicySection(
        "What stays on your phone",
        "Links, messages and QR codes you check are analysed locally on your device. SMS text you paste is never saved. If scan history is on, CyberShield saves only: the scan type, the risk score and level, the reasons found, the time, a redacted summary (for links: the website and path with query values masked), and a keyed fingerprint of the input created with a secret key held in the Android Keystore. The fingerprint cannot be turned back into the original content.",
    ),
    PolicySection(
        "Permissions",
        "Camera: used only while the QR scanner is open, to read QR codes. Frames are processed in memory by an on-device model and never stored. SMS (read only): asked for only if you open Sort my SMS inbox. Received messages are read and checked on the phone by the offline scam rules, kept in memory while the screen is open, and never uploaded, saved or added to scan history. CyberShield cannot receive or send SMS. You can turn this permission off at any time in Android settings. CyberShield does not request contacts, location, storage or phone permissions. To show app permissions, it reads the list of apps with a launcher icon using standard Android APIs, without the special \"all packages\" permission. The scam app shield can also see apps that declare SMS, notification, accessibility or device admin access, and APK files you choose to check are read on the phone and deleted from CyberShield's cache straight after.",
    ),
    PolicySection(
        "Web shield",
        "When you turn it on, the web shield uses Android's VPN feature locally: only DNS lookups pass through CyberShield, which blocks scam, tracker and user-blocked names and forwards the rest to your network's DNS server (or Quad9 if your network reports none). No other traffic goes through it, nothing is sent to a CyberShield server, and the list of recently blocked names is kept in memory only and erased when the shield stops.",
    ),
    PolicySection(
        "Sharing and backups",
        "CyberShield does not sell or share data and contains no advertising or analytics SDKs. Library telemetry and the advertising ID are disabled. App data is excluded from Android cloud backups and device-to-device transfers; the optional encrypted backup is the only way to copy it off the phone.",
    ),
    PolicySection(
        "Purchases",
        "If you buy Premium, the purchase is handled by Google Play under Google's privacy policy. CyberShield only receives whether your subscription is active.",
    ),
    PolicySection(
        "Your control",
        "You can turn off scan history, delete individual results, or delete all scan data in Settings. Uninstalling the app removes all of its data.",
    ),
    PolicySection(
        "Contact",
        "Questions about privacy can be sent to the developer through the contact details on the app's Google Play listing.",
    ),
)

@Composable
fun PrivacyPolicyScreen(onBack: () -> Unit) {
    CsScreen(title = "Privacy policy", onBack = onBack) {
        items(policy) { section ->
            CsCard {
                Text(section.title, style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.size(Spacing.sm))
                Text(section.body, style = MaterialTheme.typography.bodyMedium)
            }
        }
        item {
            Text(
                "Last updated: December 2026",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
