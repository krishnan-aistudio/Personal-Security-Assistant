package com.cybershield.app.data.learn

import com.cybershield.app.data.learn.ArticleCategory.ACCOUNTS
import com.cybershield.app.data.learn.ArticleCategory.BROWSING
import com.cybershield.app.data.learn.ArticleCategory.PAYMENTS
import com.cybershield.app.data.learn.ArticleCategory.SCAMS

/** All educational articles and tips. Stored locally; reviewed for plain, non-technical language. */
object LearnContent {

    val articles: List<Article> = listOf(
        Article(
            id = "phishing",
            title = "Phishing attacks: how fake messages steal your details",
            summary = "Learn to recognise fake emails, SMS and websites that pretend to be companies you trust.",
            category = SCAMS,
            readMinutes = 4,
            sections = listOf(
                ArticleSection(
                    "What is phishing?",
                    "Phishing is when a criminal pretends to be a bank, shop, delivery company or government office to trick you into sharing passwords, card numbers or OTPs, or into installing a harmful app.",
                ),
                ArticleSection(
                    "Warning signs",
                    "Most phishing messages share a few tell-tale signs:",
                    listOf(
                        "Urgency: \"Your account will be blocked in 24 hours\".",
                        "A link to a website whose name is slightly wrong, such as sbi-kyc-update.xyz.",
                        "A request for passwords, PINs, OTPs or card details.",
                        "Spelling mistakes, generic greetings like \"Dear customer\" and unusual sender numbers.",
                    ),
                ),
                ArticleSection(
                    "What to do",
                    "Do not tap the link. Open the official app or type the company's website address yourself. If you are unsure, call the number printed on your card or on the company's official website.",
                ),
            ),
            takeaways = listOf(
                "Genuine companies never ask for your OTP or PIN.",
                "Check the real website name before you log in.",
                "When in doubt, use the official app instead of a link.",
            ),
        ),
        Article(
            id = "upi-fraud",
            title = "Fake UPI payment requests",
            summary = "Why you never need to enter your UPI PIN to receive money, and how collect-request scams work.",
            category = PAYMENTS,
            readMinutes = 3,
            sections = listOf(
                ArticleSection(
                    "The golden rule",
                    "Your UPI PIN is only used to send money. You never need to enter it, or scan a QR code, to receive money.",
                ),
                ArticleSection(
                    "Common tricks",
                    "Scammers often pose as buyers, refund agents or friends:",
                    listOf(
                        "A \"buyer\" on a marketplace sends a collect request instead of paying you.",
                        "A fake support agent says a refund needs your approval in the UPI app.",
                        "A message claims money was sent by mistake and asks you to \"return\" it.",
                    ),
                ),
                ArticleSection(
                    "Stay safe",
                    "Read every payment screen carefully. If it says \"Pay\" or asks for your PIN, money is leaving your account. Decline requests you do not recognise and check your bank statement, not screenshots, for incoming payments.",
                ),
            ),
            takeaways = listOf(
                "PIN = paying. Never enter it to receive money.",
                "Decline unknown collect requests.",
                "Confirm payments in your bank app, not in screenshots.",
            ),
        ),
        Article(
            id = "qr-scams",
            title = "QR code scams",
            summary = "QR codes can hide fake payment requests or phishing websites. Here is how to scan safely.",
            category = PAYMENTS,
            readMinutes = 3,
            sections = listOf(
                ArticleSection(
                    "Why QR codes are risky",
                    "You cannot read a QR code with your eyes, so you do not know where it leads until you scan it. Criminals stick fake QR codes over real ones on parking meters and shop counters, or send them in messages.",
                ),
                ArticleSection(
                    "Before you open a QR code",
                    "Use CyberShield's QR scanner to see the destination first:",
                    listOf(
                        "Check the website name or the payee's UPI ID and name.",
                        "Be suspicious of QR codes that claim to give you a refund, prize or cashback.",
                        "Do not scan QR codes sent by strangers.",
                    ),
                ),
            ),
            takeaways = listOf(
                "Scanning a payment QR code always sends money.",
                "Look at the destination before opening it.",
                "Check for stickers placed over the original QR code.",
            ),
        ),
        Article(
            id = "otp-fraud",
            title = "OTP fraud",
            summary = "An OTP is the final key to your account. Learn the excuses scammers use to get it.",
            category = SCAMS,
            readMinutes = 3,
            sections = listOf(
                ArticleSection(
                    "What an OTP does",
                    "A one-time password confirms that you, and only you, approve a login or payment. Anyone who has it can act as you for a few minutes.",
                ),
                ArticleSection(
                    "Excuses scammers use",
                    "They often call pretending to help:",
                    listOf(
                        "\"Tell me the code we sent to cancel a suspicious transaction.\"",
                        "\"Share the OTP to receive your reward or refund.\"",
                        "\"I sent my code to your number by mistake, please forward it.\"",
                    ),
                ),
                ArticleSection(
                    "If you shared an OTP",
                    "Call your bank immediately using the number on your card to block transactions, change your passwords, and report the fraud. In India call 1930 or visit cybercrime.gov.in.",
                ),
            ),
            takeaways = listOf(
                "Never share an OTP, not even with someone claiming to be from your bank.",
                "Read the whole OTP message: it says what you are approving.",
                "Act quickly if you shared one by mistake.",
            ),
        ),
        Article(
            id = "fake-bank-sms",
            title = "Spotting fake banking messages",
            summary = "How to tell a real bank alert from a fake KYC or account-blocking message.",
            category = SCAMS,
            readMinutes = 4,
            sections = listOf(
                ArticleSection(
                    "Real bank alerts",
                    "Genuine alerts usually confirm something you did: a payment, a withdrawal or a login. They show part of your account number and remind you never to share your OTP.",
                ),
                ArticleSection(
                    "Fake bank messages",
                    "Fake messages try to make you act:",
                    listOf(
                        "\"Your KYC has expired, update now or your account will be blocked.\"",
                        "\"Your reward points expire today, redeem here.\"",
                        "\"Your card is suspended, call this number.\"",
                        "They include a link to a site that is not your bank's official domain.",
                    ),
                ),
                ArticleSection(
                    "Check it safely",
                    "Paste the message into CyberShield's SMS checker. Then open your bank's official app or call the number on the back of your card. Banks complete KYC through their app or branch, never through SMS links.",
                ),
            ),
            takeaways = listOf(
                "Banks do not send KYC links by SMS.",
                "Never call numbers given in a suspicious message.",
                "Use the official app to check your account.",
            ),
        ),
        Article(
            id = "passwords",
            title = "Password security made simple",
            summary = "Create strong passwords you can remember and protect your accounts with two-step verification.",
            category = ACCOUNTS,
            readMinutes = 4,
            sections = listOf(
                ArticleSection(
                    "Use passphrases",
                    "A passphrase of four or more random words, such as \"mango-river-lamp-cloud\", is easier to remember and harder to guess than \"P@ssw0rd1\".",
                ),
                ArticleSection(
                    "One account, one password",
                    "When one website is hacked, criminals try the same email and password everywhere else. Use a different password for each important account, especially email and banking.",
                    listOf(
                        "A password manager can remember them for you.",
                        "Your email password is the most important: it can reset all the others.",
                    ),
                ),
                ArticleSection(
                    "Turn on two-step verification",
                    "Two-step verification asks for a second proof, such as a code or a prompt on your phone. Even if your password leaks, your account stays protected.",
                ),
            ),
            takeaways = listOf(
                "Long passphrases beat short complex passwords.",
                "Never reuse your email or banking password.",
                "Enable two-step verification on important accounts.",
            ),
        ),
        Article(
            id = "public-wifi",
            title = "Staying safe on public Wi-Fi",
            summary = "Free Wi-Fi in cafés, airports and stations is convenient but not always private.",
            category = BROWSING,
            readMinutes = 3,
            sections = listOf(
                ArticleSection(
                    "The risk",
                    "On open networks, other people nearby may be able to see unencrypted traffic, and criminals can create fake hotspots with names like \"Free_Airport_WiFi\".",
                ),
                ArticleSection(
                    "Safe habits",
                    "A few habits keep you protected:",
                    listOf(
                        "Ask staff for the exact network name before connecting.",
                        "Avoid banking and shopping on public Wi-Fi; use mobile data instead.",
                        "Only enter details on websites that use HTTPS.",
                        "Turn off automatic connection to open networks.",
                        "Forget the network when you leave.",
                    ),
                ),
            ),
            takeaways = listOf(
                "Use mobile data for banking.",
                "Confirm the network name with staff.",
                "Look for HTTPS before entering any details.",
            ),
        ),
        Article(
            id = "social-engineering",
            title = "Social engineering: when scammers hack people, not phones",
            summary = "Manipulation tricks that create fear, greed or trust, and how to slow down and stay in control.",
            category = SCAMS,
            readMinutes = 4,
            sections = listOf(
                ArticleSection(
                    "How it works",
                    "Social engineering uses emotions to make you act before you think. The criminal may pretend to be a police officer, a relative in trouble, a customer-care agent or your boss.",
                ),
                ArticleSection(
                    "Pressure tactics",
                    "Watch for these signs:",
                    listOf(
                        "Fear: \"There is a case against you\", \"Your parcel contains illegal items\".",
                        "Urgency: \"You must pay within one hour\".",
                        "Secrecy: \"Do not tell anyone, stay on the video call\".",
                        "Requests to install screen-sharing apps like AnyDesk.",
                    ),
                ),
                ArticleSection(
                    "Take back control",
                    "Hang up and call back using an official number. Talk to someone you trust. Real police and government officials never demand payments over the phone or keep you on a \"digital arrest\" video call.",
                ),
            ),
            takeaways = listOf(
                "Pause: urgency is a red flag.",
                "Verify through an official channel.",
                "Never install remote-access apps for strangers.",
            ),
        ),
        Article(
            id = "fake-jobs",
            title = "Fake job offers and task scams",
            summary = "Part-time jobs that pay for likes or reviews usually end with a demand for your money.",
            category = SCAMS,
            readMinutes = 3,
            sections = listOf(
                ArticleSection(
                    "How the scam unfolds",
                    "You get a message offering easy money for simple tasks like liking videos. The first few payments are real and small. Then you are asked to \"invest\" or pay a fee to unlock bigger earnings, and that money is never returned.",
                ),
                ArticleSection(
                    "Red flags",
                    "Be careful when:",
                    listOf(
                        "A job offer arrives on WhatsApp or Telegram without an application.",
                        "The pay is far higher than normal for little work.",
                        "You must pay a registration, training or deposit fee.",
                        "Interviews happen only by chat.",
                    ),
                ),
            ),
            takeaways = listOf(
                "Real employers never charge you to work.",
                "Search the company name with \"scam\" before replying.",
                "Stop immediately if asked to pay to withdraw earnings.",
            ),
        ),
        Article(
            id = "shopping-scams",
            title = "Online shopping scams",
            summary = "Fake stores, unbelievable discounts and fake delivery messages, and how to shop safely.",
            category = BROWSING,
            readMinutes = 4,
            sections = listOf(
                ArticleSection(
                    "Fake shops",
                    "Scam stores copy real brands and advertise huge discounts on social media. After payment the product never arrives, or a cheap copy does.",
                ),
                ArticleSection(
                    "Check before you buy",
                    "A few quick checks help:",
                    listOf(
                        "Check the website name with CyberShield's link scanner.",
                        "Look for a real address, phone number and return policy.",
                        "Search for reviews from other buyers outside the store's own site.",
                        "Prefer cash on delivery or trusted payment methods with buyer protection.",
                    ),
                ),
                ArticleSection(
                    "Fake delivery messages",
                    "Messages saying a parcel is held and you must pay a small fee are a common way to steal card details. Track deliveries in the shop's own app.",
                ),
            ),
            takeaways = listOf(
                "If a deal looks too good to be true, it usually is.",
                "Verify the store's real website.",
                "Track parcels only through official apps.",
            ),
        ),
    )

    val tips: List<SecurityTip> = listOf(
        SecurityTip("tip-otp", "Never share your OTP", "No bank, company or official will ever ask for it.", "otp-fraud"),
        SecurityTip("tip-upi", "PIN means paying", "You never enter your UPI PIN to receive money.", "upi-fraud"),
        SecurityTip("tip-links", "Pause before you tap", "Check any unexpected link with CyberShield before opening it.", "phishing"),
        SecurityTip("tip-qr", "Look before you pay", "Check the payee name when you scan a payment QR code.", "qr-scams"),
        SecurityTip("tip-kyc", "KYC is never done by SMS", "Ignore messages asking you to update KYC through a link.", "fake-bank-sms"),
        SecurityTip("tip-password", "Use a passphrase", "Four random words make a strong, memorable password.", "passwords"),
        SecurityTip("tip-wifi", "Bank on mobile data", "Avoid banking or shopping on public Wi-Fi.", "public-wifi"),
        SecurityTip("tip-remote", "No screen sharing", "Never install AnyDesk or similar apps for someone who called you.", "social-engineering"),
        SecurityTip("tip-jobs", "Jobs don't charge fees", "Real employers never ask you to pay to work.", "fake-jobs"),
        SecurityTip("tip-updates", "Keep your phone updated", "Security updates fix holes that criminals use.", null),
        SecurityTip("tip-permissions", "Review app permissions", "Remove camera, microphone or location access from apps that don't need it.", null),
        SecurityTip("tip-report", "Report cyber fraud fast", "In India, call 1930 or visit cybercrime.gov.in as soon as possible.", "otp-fraud"),
    )
}
