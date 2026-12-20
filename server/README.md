# CyberShield server

A small, privacy-preserving API that powers CyberShield's optional online protection. It holds the
third-party API keys (so they are never built into the APK), stores community scam-number reports and
regional scam alerts, and keeps end-to-end encrypted backups.

It is plain TypeScript on [Hono](https://hono.dev) with standard SQL, so the same code runs on:

- **Cloudflare Workers + D1** (free tier, no credit card), or
- **any server with Node.js 22.5+** (your own VPS, a home server, Docker), using a local SQLite file.

## What it never sees

| Feature | What the phone sends | Stored? |
|---|---|---|
| Live threat feeds | 4-byte SHA-256 prefixes of URL expressions, and the domain name | Short cache keyed by hash or domain |
| App reputation | SHA-256 of the app's APK | 24 h cache keyed by hash |
| E-mail breach check | The e-mail address | Never stored or logged |
| Scam numbers | SHA-256 of the normalised number or sender ID | Hash, hashed install id, category |
| Scam alerts | Region code | Alerts you publish |
| AI analysis | Message with numbers, links, e-mails and UPI IDs removed on the phone | Never stored or logged |
| Encrypted backup | AES-256-GCM ciphertext; key derived on the phone from the recovery code | Ciphertext only |

Rate limits use daily counters keyed by a hash of the app's random install id (or a hash of the IP).

## API keys you need (all optional)

Each missing key simply turns that feature off; `GET /v1/health` tells the app what is available.

| Secret | Feature | Where to get it | Cost |
|---|---|---|---|
| `SAFE_BROWSING_API_KEY` | Live threat feeds (Google) | Google Cloud console: enable "Safe Browsing API", create an API key | Free for non-commercial use; commercial apps need Google's Web Risk API |
| `URLHAUS_AUTH_KEY` | Live threat feeds (malware domains) | [auth.abuse.ch](https://auth.abuse.ch/) | Free |
| `VIRUSTOTAL_API_KEY` | App reputation | [virustotal.com](https://www.virustotal.com/) account, API key | Free public API is 4 lookups/min and non-commercial; premium for production |
| `HIBP_API_KEY` | E-mail breach check | [haveibeenpwned.com/API/Key](https://haveibeenpwned.com/API/Key) | Paid subscription |
| `ANTHROPIC_API_KEY` | AI message analysis | [Claude Console](https://platform.claude.com/) | Pay per use |
| `FCM_SERVICE_ACCOUNT_JSON` | Push scam alerts | Firebase console > Project settings > Service accounts > Generate new private key (paste the whole JSON) | Free |
| `ADMIN_TOKEN` | Publishing scam alerts | Any long random string you make up, e.g. `openssl rand -hex 32` | – |

The password breach check, link expansion, domain age and Wi-Fi check need no server at all.

Read each provider's terms before launch: Google Safe Browsing and the free VirusTotal API are for
non-commercial use, so a paid app should move to Google Web Risk and VirusTotal premium.

## Option A: Cloudflare Workers + D1

```bash
cd server
npm install
npx wrangler login
npx wrangler d1 create cybershield          # copy the printed database_id into wrangler.toml
npm run db:init:remote                      # creates the tables
npx wrangler secret put ADMIN_TOKEN         # repeat for each key you have
npm run deploy                              # prints https://cybershield-api.<you>.workers.dev
```

For local development: `npm run db:init:local && npm run dev` (put secrets in a `.dev.vars` file, which git ignores).

## Option A2: deploy from GitHub (no computer needed)

1. Cloudflare dashboard: open **Workers & Pages** once so your `workers.dev` subdomain exists.
2. Create an API token (My Profile > API Tokens > Create Token > template **Edit Cloudflare Workers**,
   then add the permission **Account > D1 > Edit**). Copy your **Account ID** from the dashboard home.
3. GitHub repo > Settings > Secrets and variables > Actions > **New repository secret** for
   `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `ADMIN_TOKEN` and any of the API keys above.
4. Actions tab > **Deploy server to Cloudflare** > Run workflow. The run summary shows the server URL.
5. To build that URL into the CI APK, add a repository **variable** `CYBERSHIELD_BACKEND_URL`.

The workflow creates the D1 database if needed, keeps existing data, and can be re-run after
adding or changing keys.

## Option B: your own server (Node.js 22.5+)

```bash
cd server
npm ci
npm run build:node
export ADMIN_TOKEN=... SAFE_BROWSING_API_KEY=...   # any keys you have
export DATABASE_PATH=/var/lib/cybershield/cybershield.sqlite PORT=8787
npm start
```

Put it behind HTTPS (for example Caddy or nginx with Let's Encrypt): the app only talks to `https://`
servers in release builds. A `Dockerfile` is included: `docker build -t cybershield-api . && docker run -p 8787:8787 -v cybershield:/data cybershield-api`.

To move from Cloudflare to your own server later, export D1 with
`npx wrangler d1 export cybershield --remote --output=dump.sql`, load it with `sqlite3 cybershield.sqlite < dump.sql`,
and point the app at the new URL. To use PostgreSQL instead, write one more adapter in
`src/storage/` implementing the three-method `Db` interface; the SQL is standard.

## Point the app at your server

Add to the project's `local.properties` (or pass `-Pcybershield.backendUrl=...`, or set `CYBERSHIELD_BACKENDURL`):

```
cybershield.backendUrl=https://cybershield-api.<you>.workers.dev
# Optional, for push alerts (Firebase console > Project settings > Your apps > Android app):
cybershield.firebase.appId=1:1234567890:android:abcdef
cybershield.firebase.apiKey=AIza...
cybershield.firebase.projectId=your-project
cybershield.firebase.senderId=1234567890
```

Without a backend URL the app still offers the checks that need no server. Debug builds also allow
`http://10.0.2.2:8787` so the emulator can reach a server running on your computer.

## Publishing a scam alert

```bash
curl -X POST https://<your-server>/v1/admin/alerts \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"region":"IN","severity":"critical","title":"Fake electricity bill SMS","body":"Messages claiming your power will be cut tonight are a scam. Do not call the number or install any app."}'
```

Phones with scam alerts on get it as a push notification (if Firebase is set up) and in their
twice-daily background check. Remove one with `DELETE /v1/admin/alerts/<id>`.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/health` | Which features are configured |
| POST | `/v1/url/reputation` | `{hashPrefixes[], host}` → Safe Browsing full hashes + URLhaus verdict |
| POST | `/v1/apps/reputation` | `{sha256}` → VirusTotal detection counts |
| POST | `/v1/breach/email` | `{email}` → breaches |
| GET | `/v1/numbers/:hash` | Report counts by category |
| POST | `/v1/numbers/report` | `{numberHash, category}` (needs `X-Install-Id`) |
| GET | `/v1/alerts?region=IN&since=0` | Regional + global alerts |
| POST/DELETE | `/v1/admin/alerts` | Publish / remove alerts (admin token) |
| POST | `/v1/ai/analyze` | `{text}` → `{verdict, confidence, tactics, explanation, advice}` |
| PUT/GET/DELETE | `/v1/backup/:id` | Encrypted backup (Bearer token derived from the recovery code) |

## Tests

```bash
npm test        # API tests with an in-memory SQLite database and mocked providers
npm run typecheck
```
