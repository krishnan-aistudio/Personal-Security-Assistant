# CyberShield – Personal Security Assistant

CyberShield helps everyday smartphone users spot phishing links, scam SMS, malicious QR codes and over-reaching app permissions. Every scan runs **on the device**, with no account and no login. **Optional online protection** (off by default, opt-in per feature) adds live threat feeds, breach checks, scam-number reports, scam alerts and more, through a small privacy-preserving server in [`server/`](server/README.md) that you can run on Cloudflare's free tier or on your own machine. The optional **web shield** is an on-device DNS firewall (local VPN) that forwards allowed lookups to the phone's normal resolver and sends nothing to the CyberShield server.

## Features

| Area | What it does |
|---|---|
| **Home** | Security checkup (screen lock, patch age, Android version, developer options, permission review, scam awareness), quick scans, recent activity, tip of the day, Premium entry. The score is clearly labelled as covering only the listed checks, never as "malware-free". |
| **URL scanner** | Local, deterministic analysis: safe manual parsing, IDN/punycode, IP hosts (incl. decimal/hex), `@` user-info tricks, excessive subdomains, homoglyph / mixed-script detection, brand impersonation (incl. `paypa1`-style substitutions), shorteners, abused TLDs, free-hosting platforms, redirect & sensitive query parameters, APK downloads, missing HTTPS, dangerous schemes (`javascript:`, `data:`, `intent:`), bundled blocklist. Accepts paste, the Share sheet and the text-selection menu. Links are never opened automatically; high-risk links require an explicit "I understand the risk" confirmation. |
| **SMS scam detector** | Paste-only (no SMS permission). 36 configurable regex rules in 12 scam families (fake bank, KYC, fake payment/refund, OTP/PIN requests, lottery, urgency, impersonation, jobs, remote-access apps, investment, call-to-action, personal data), safety-advice neutralisation to avoid false positives on genuine bank alerts, embedded-link analysis and combination rules. The message text is never saved. |
| **Scam app shield** | Checks `.apk` files before install (pick a file, share it, or "Open with CyberShield" from WhatsApp/Downloads) and scans installed apps. Offline rules for lure names (wedding invitation, court summons, e-Challan/RTO, electricity disconnection, KYC/reward, courier, fake photo/document), double extensions like `.pdf.apk`, sideloaded bank/government lookalikes, predatory loan apps reading contacts or photos, SMS/OTP access, accessibility services, notification listeners, device admin, overlays, call control, hidden icons and permission-dodging old target SDKs. High-risk files can be deleted (where the file's provider allows it) and flagged apps open Android's uninstall prompt. |
| **Web shield** | On-device DNS firewall using `VpnService`. Only one private DNS address is routed into the app; scam domains (bundled blocklist), ~200 tracker/ad domains and user-blocked domains get NXDOMAIN, everything else is forwarded to the real network's DNS (Quad9 fallback). No other traffic passes through it. Scam domains are blocked at once; by default a new tracker or ad domain is let through and the user is asked (notification with Block / Allow, or in the app) whether to block it. Each blocked or pending lookup shows which app made it (Android 10+, via `getConnectionOwnerUid`). Any blocked domain can be allowed again, and any allowed one blocked again. Per-category switches, allow/block lists, recent-blocks view kept in memory only, Always-on VPN support, and a warning when Private DNS in strict mode bypasses it. |
| **App firewall** | Switch internet off for any app (Scan > App firewall). Uses the same `VpnService`: only the blocked apps are put in the VPN (`addAllowedApplication`), with every IPv4 and IPv6 route, and their packets are dropped on the phone (DNS lookups get an instant NXDOMAIN so apps fail fast). Other apps never touch the VPN. Android allows one VPN at a time, so the web shield pauses while the firewall blocks apps and resumes by itself afterwards. The decision logic and packet handling live in `domain/.../engine/firewall` and are unit tested. |
| **QR scanner** | CameraX + ML Kit **bundled** model (offline). Live scanning or from an image (photo picker, no storage permission). Classifies web links, UPI payment requests, Wi-Fi, phone, SMS, email, app links and text, shows the destination first, and never opens it automatically. Graceful handling of denied / permanently denied camera permission. |
| **Privacy (permission checker)** | Lists launcher apps (respecting Android 11+ package visibility via `<queries>`, no `QUERY_ALL_PACKAGES`), with icon, package name and granted camera, microphone, location, contacts, SMS and other sensitive groups, plus why each matters. Deep-links to Android's App info to manage permissions. Never labels an app malicious. |
| **Learn** | 10 offline guides (phishing, UPI, QR scams, OTP fraud, fake bank SMS, passwords, public Wi-Fi, social engineering, fake jobs, shopping scams) with categories, search, article detail, progress and 12 quick tips. |
| **History** | Room database storing only redacted summaries (query values and token-like path segments masked) and an HMAC fingerprint keyed in the **Android Keystore**. Filtering, delete, clear all, retention (30 days free / 365 Premium), CSV export (Premium). |
| **Premium** | `SubscriptionRepository`, `EntitlementManager`, `PremiumFeatureGate`, `SubscriptionStatus`. A mock repository simulates purchases for development; Play Billing is isolated behind the interface and selected only in `di/BillingModule.kt`. Core protection is never paywalled. |
| **Online protection (opt-in)** | Each feature is off until the user turns it on, after a dialog that shows exactly what is sent and to whom. **Live threat feeds:** Google Safe Browsing v5 hash search (only 4-byte hash prefixes leave the phone; full-hash matching happens on the device) and abuse.ch URLhaus by domain. **Free phishing and malware lists** (no server or keys): the OpenPhish community feed and Phishunt (CC0) are downloaded every 6 hours and matched on the phone, plus Quad9 and Cloudflare security DNS (DNS-over-HTTPS; a domain counts as blocked only if the filtering resolver refuses it while its unfiltered twin resolves it). **Link expansion:** follows redirects hop by hop with HEAD requests, no cookies, never loads pages, and analyses the real destination. **Domain age:** public RDAP lookup, warns on domains younger than 30 / 180 days. **Password breach check:** Have I Been Pwned k-anonymity range API (5-character SHA-1 prefix). **E-mail breach check** (HIBP, via the server, not stored). **App reputation:** VirusTotal lookup by APK SHA-256. **Scam numbers:** community reports keyed by a hash of the normalised number or Indian DLT sender ID. **Wi-Fi safety:** security type, captive portal, VPN / Private DNS, DNS-hijack and NXDOMAIN-rewrite tests, no location permission. **Scam alerts:** regional alerts by background check and optional FCM topic push (no device tokens stored). **AI analysis** (Premium, user-started): message redacted on the phone, then classified by Claude. **Encrypted backup** (Premium): AES-256-GCM, key derived from a recovery code that never leaves the phone. Online findings are merged into the same transparent 0–100 score. |
| **Settings / About** | Theme (system/light/dark), history toggle, delete all data, detection rule list, privacy policy, about & limitations. |

## Risk scoring

Each finding adds the points of its severity (Low 10, Medium 20, High 35, Critical 60, with a few documented overrides), duplicate rules count once, and the total is capped at 100.

| Score | Category |
|---|---|
| 0–24 | Low risk (shown as "no warning signs found", never "safe") |
| 25–49 | Medium risk |
| 50–74 | High risk |
| 75–100 | Very high risk |

Every result shows the score, category, each reason with its points, a recommended action, and a reminder that offline checks cannot detect newly reported threats.

## Architecture

```
:domain  (pure Kotlin/JVM, no Android, no network)
  model/        RiskLevel, Severity, Finding, scan results
  engine/url    UrlParser, DomainUtils, DefaultUrlAnalyzer, DomainBlocklist
  engine/sms    SmsDetectionRule, DefaultSmsRules, RuleBasedSmsAnalyzer
  engine/qr     DefaultQrAnalyzer
  engine/permission  DefaultPermissionAnalyzer
  engine/scoring     DefaultRiskScoringEngine
  engine/checkup     SecurityCheckupCalculator
  premium/      SubscriptionRepository, EntitlementManager, PremiumFeatureGate
  repository/   repository interfaces, InputHasher
  usecase/      ScanUrl/ScanSms/ScanQr use cases
  online/       opt-in online features: settings, Safe Browsing hashing, URL signal evaluation,
                password k-anonymity, phone normalisation, message redaction, Wi-Fi evaluation,
                app reputation verdicts, backup crypto (still no network code: the app does the I/O)
:app     (Android: Compose UI, MVVM, Hilt, Room, DataStore, CameraX, ML Kit)
  data/         Room entities & DAOs, repositories, DataStore prefs, Keystore hasher, platform sources, learn content
  data/online/  HTTPS client, server client, direct lookups (RDAP, Pwned Passwords, redirects),
                Wi-Fi probe, alerts (WorkManager + optional FCM), encrypted backup
  billing/      MockSubscriptionRepository
  di/           Hilt modules (engines, data, billing)
  ui/           theme + design system components, navigation, feature screens and ViewModels
```

Every analyzer is an interface with a default implementation, injected with Hilt and independently unit-tested on the JVM.

## Tech stack

Kotlin 2.4 · Jetpack Compose (BOM 2026.12.00) · Material 3 with adaptive navigation (bottom bar on phones, rail on tablets) · MVVM + Clean Architecture · Hilt 2.61 · Room 2.8 · DataStore 1.3 · Coroutines & Flow · type-safe Navigation Compose 2.10 · CameraX 1.7 · ML Kit Barcode Scanning 17.3 (bundled) · Play Billing 9.2 (dependency, isolated) · AGP 9.5 · Gradle 9.9.

- `minSdk` 26, `targetSdk` 37, `compileSdk` 37.2 (minor API level 2, required by Compose 1.13).

## Online protection setup

Online features are optional. Without any setup the app offers the ones that need no server (link expansion, domain age, password breach check, Wi-Fi check). To enable the rest:

1. Deploy the server: see [server/README.md](server/README.md) (Cloudflare Workers + D1 free tier, or Node.js on your own machine; the same code runs on both).
2. Add `cybershield.backendUrl=https://...` to `local.properties` (and the optional `cybershield.firebase.*` values for push alerts).
3. Add whichever API keys you have to the server. Each missing key just switches that feature off.

## Setup

1. Install **Android Studio** (latest stable) with Android SDK Platform 37.2 and JDK 21 (the bundled JBR works; Robolectric needs Java 21 for Android 15+ tests).
2. Open the project folder. Android Studio downloads Gradle 9.9.4 via the wrapper.
3. Run the `app` configuration on a device or emulator (Android 8.0+).

Command line:

```bash
./gradlew :app:assembleDebug          # debug APK in app/build/outputs/apk/debug
./gradlew :domain:test                # security engine tests (pure JVM)
./gradlew :app:testDebugUnitTest      # Room, privacy and platform tests (Robolectric)
./gradlew :app:connectedDebugAndroidTest  # Compose UI tests on a device/emulator
./gradlew :app:assembleRelease        # minified release (signed when a release keystore is configured)
```

## Continuous integration

`.github/workflows/android.yml` runs on every push to `main`, on pull requests and on demand. It runs all unit tests, builds the debug and minified release APKs, and uploads the debug APK (`CyberShield-debug-apk`) and test reports as artifacts. Download them from the run's summary page under **Actions**.

## Tests

- **Server (15 tests, `cd server && npm test`):** hash-prefix-only threat lookups and caching, input validation, VirusTotal and HIBP handling (e-mail never stored), one report per install for scam numbers, admin-only alerts with regional push topics, AI endpoint, encrypted backup ownership, and rate limiting.

- **Engines (94 tests):** online-feature logic (Safe Browsing expressions per the spec example, hash-prefix matching, domain-age bands, redirect evaluation, HIBP range parsing, phone and sender-ID normalisation, message redaction, Wi-Fi scoring, VirusTotal verdicts, backup encryption round-trip and wrong-key rejection),  URL parsing, registrable domains, IP detection, URL risk scoring, brand impersonation, homoglyphs, shorteners, parameters, blocklist, classification bands, SMS scams (KYC, OTP, lottery, payment, electricity, courier, job, remote access), false positives on genuine OTP/debit alerts and personal messages, rule enable/disable, invalid rule patterns, QR content types, permission analysis, checkup scoring, redaction, and an **offline guarantee** test that fails if networking code appears in the engines.
- **App (25 tests):** Room DAO operations, cascade deletes, retention, rule seeding; repository privacy tests proving query values, OTPs and SMS text never reach the database and nothing is stored when history is off; camera permission denial states; manifest privacy checks (HTTPS-only network config, no SMS/contacts/location permissions, advertising ID and library telemetry removed); platform code on **Android 8.0, 10, 12, 13 and 16** via Robolectric.

## Going to production

- **Blocklist:** `app/src/main/assets/blocklist/domains.txt` ships with test entries only. Populate it at build time from a threat feed you are licensed to redistribute.
- **Billing:** create subscription products in Play Console, add a `PlayBillingSubscriptionRepository` implementing `SubscriptionRepository` (Play Billing is already a dependency), and switch the binding in `di/BillingModule.kt` (or use the `USE_PLAY_BILLING` build flag). No engine or screen changes are needed.
- **Signing:** the release build is signed when a keystore is configured (see *Release signing* below); keystores are git-ignored.
- **Online services:** Google Safe Browsing and the free VirusTotal API are licensed for non-commercial use; a paid app should switch to Google Web Risk and VirusTotal premium. HIBP e-mail search needs a paid key. The OpenPhish community feed allows only limited commercial use; check its terms (or buy its paid feed) before selling the app.
- **Server abuse protection:** requests are rate-limited per random install ID; consider adding Play Integrity checks before a large launch, and verify Premium purchases on the server once Play Billing is live.
- **Privacy policy:** the in-app policy reflects the current behaviour; publish the same text on your Play listing and add a contact address.

## Release signing

The release build signs itself when a keystore is configured, through Gradle properties, environment variables or `local.properties`:

```properties
cybershield.signing.storeFile=/path/to/cybershield-release.jks
cybershield.signing.storePassword=...
cybershield.signing.keyAlias=cybershield      # optional, default "cybershield"
cybershield.signing.keyPassword=...           # optional, defaults to the store password
```

In CI, add these repository secrets (Settings > Secrets and variables > Actions) and every push to `main` uploads a signed release APK and AAB as the `CyberShield-release-signed` artifact:

| Secret | Value |
| --- | --- |
| `CYBERSHIELD_KEYSTORE_BASE64` | the keystore file, base64-encoded (`base64 -w0 cybershield-release.jks`) |
| `CYBERSHIELD_KEYSTORE_PASSWORD` | the keystore password |
| `CYBERSHIELD_KEY_ALIAS` | optional, default `cybershield` |
| `CYBERSHIELD_KEY_PASSWORD` | optional, defaults to the keystore password |

Keep a backup of the keystore and its password. Android only installs an update signed with the same key, so a lost key means users have to uninstall and reinstall.
