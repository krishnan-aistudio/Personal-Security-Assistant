import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { secureHeaders } from "hono/secure-headers";
import { z } from "zod";
import { cached } from "./cache.ts";
import type { Config } from "./config.ts";
import { allow } from "./rateLimit.ts";
import { claudeAnalyzer, type AiAnalyzer } from "./services/ai.ts";
import { fcmSender, type PushSender } from "./services/fcm.ts";
import { breachesForEmail } from "./services/hibp.ts";
import { searchHashes, type FullHashMatch } from "./services/safeBrowsing.ts";
import { lookupHost, type UrlhausHostResult } from "./services/urlhaus.ts";
import { fileReport, RateLimitedUpstream, type FileReputation } from "./services/virusTotal.ts";
import type { Db } from "./storage/db.ts";
import { HASH_PREFIX, HEX64, HOSTNAME, UUID, nowSeconds, safeEqual, sha256Hex, type Fetch } from "./util.ts";

export interface AppDeps {
  db: Db;
  config: Config;
  fetch?: Fetch;
  ai?: AiAnalyzer | null;
  push?: PushSender | null;
  /** Logs operational errors. Never receives request bodies. */
  log?: (message: string) => void;
}

export const NUMBER_CATEGORIES = ["bank_fraud", "kyc", "upi_payment", "lottery_prize", "job_offer", "loan", "impersonation", "spam", "other"] as const;
export const ALERT_SEVERITIES = ["info", "warning", "critical"] as const;
const MAX_BACKUP_CHARS = 700_000; // ~512 KB of ciphertext as base64

export function createApp(deps: AppDeps) {
  const { db, config } = deps;
  const fetchFn: Fetch = deps.fetch ?? ((input, init) => fetch(input, init));
  const log = deps.log ?? ((message: string) => console.error(message));
  const ai = deps.ai !== undefined ? deps.ai : config.anthropicApiKey ? claudeAnalyzer(config.anthropicApiKey, config.aiModel) : null;
  const push = deps.push !== undefined ? deps.push : config.fcmServiceAccountJson ? fcmSender(fetchFn, config.fcmServiceAccountJson) : null;

  const app = new Hono();
  app.use("*", secureHeaders());
  app.use("*", bodyLimit({ maxSize: 1024 * 1024, onError: (c) => c.json({ error: "payload_too_large" }, 413) }));

  /**
   * Identity for rate limiting: the app's random install id, or the client IP as a fallback.
   * Both are hashed, so no IP address or install id is written to storage.
   */
  async function caller(c: Context): Promise<string> {
    const installId = c.req.header("X-Install-Id");
    if (installId && UUID.test(installId)) return `i:${await sha256Hex(`rl:${installId.toLowerCase()}`)}`;
    const ip = c.req.header("CF-Connecting-IP") ?? c.req.header("X-Forwarded-For")?.split(",")[0]?.trim() ?? "unknown";
    return `ip:${await sha256Hex(`rl:${ip}`)}`;
  }

  async function limited(c: Context, group: string, expensive = false): Promise<Response | null> {
    const ok = await allow(db, `${group}:${await caller(c)}`, expensive ? config.dailyLimitExpensive : config.dailyLimitDefault);
    return ok ? null : c.json({ error: "rate_limited" }, 429);
  }

  async function parse<T extends z.ZodType>(c: Context, schema: T): Promise<z.infer<T> | null> {
    const body = await c.req.json().catch(() => undefined);
    const result = schema.safeParse(body);
    return result.success ? result.data : null;
  }

  app.onError((error, c) => {
    log(`Request to ${c.req.path} failed: ${error instanceof Error ? error.message : String(error)}`);
    return c.json({ error: "server_error" }, 500);
  });

  app.get("/", (c) => c.json({ service: "cybershield-api", docs: "See server/README.md" }));

  /** Tells the app which server-side features are configured. */
  app.get("/v1/health", (c) =>
    c.json({
      ok: true,
      version: 1,
      features: {
        threatFeeds: Boolean(config.safeBrowsingApiKey || config.urlhausAuthKey),
        safeBrowsing: Boolean(config.safeBrowsingApiKey),
        urlhaus: Boolean(config.urlhausAuthKey),
        appReputation: Boolean(config.virusTotalApiKey),
        emailBreach: Boolean(config.hibpApiKey),
        scamNumbers: true,
        scamAlerts: true,
        pushAlerts: Boolean(push),
        aiAnalysis: Boolean(ai),
        cloudBackup: true,
      },
    }),
  );

  // ---- Live threat feeds -------------------------------------------------------------------
  const urlReputationSchema = z.object({
    hashPrefixes: z.array(z.string().regex(HASH_PREFIX)).max(30).default([]),
    host: z.string().toLowerCase().regex(HOSTNAME).optional(),
  });

  app.post("/v1/url/reputation", async (c) => {
    const blocked = await limited(c, "url");
    if (blocked) return blocked;
    const input = await parse(c, urlReputationSchema);
    if (!input) return c.json({ error: "invalid_request" }, 400);

    let safeBrowsing: { available: boolean; matches: FullHashMatch[] } = { available: false, matches: [] };
    if (config.safeBrowsingApiKey && input.hashPrefixes.length > 0) {
      const prefixes = [...new Set(input.hashPrefixes)].sort();
      const key = `sb:${await sha256Hex(prefixes.join(","))}`;
      try {
        const result = await cached(db, key, 300, () => searchHashes(fetchFn, config.safeBrowsingApiKey!, prefixes));
        safeBrowsing = { available: true, matches: result.matches };
      } catch (error) {
        log(`Safe Browsing lookup failed: ${(error as Error).message}`);
      }
    }

    let urlhaus: ({ available: boolean } & Partial<UrlhausHostResult>) = { available: false };
    if (config.urlhausAuthKey && input.host) {
      try {
        const result = await cached(db, `uh:${input.host}`, 900, () => lookupHost(fetchFn, config.urlhausAuthKey!, input.host!));
        urlhaus = { available: true, ...result };
      } catch (error) {
        log(`URLhaus lookup failed: ${(error as Error).message}`);
      }
    }
    return c.json({ safeBrowsing, urlhaus });
  });

  // ---- App reputation (VirusTotal) ---------------------------------------------------------
  app.post("/v1/apps/reputation", async (c) => {
    if (!config.virusTotalApiKey) return c.json({ error: "not_configured" }, 503);
    const blocked = await limited(c, "apps", true);
    if (blocked) return blocked;
    const input = await parse(c, z.object({ sha256: z.string().toLowerCase().regex(HEX64) }));
    if (!input) return c.json({ error: "invalid_request" }, 400);
    try {
      const report: FileReputation = await cached(db, `vt:${input.sha256}`, 86_400, () =>
        fileReport(fetchFn, config.virusTotalApiKey!, input.sha256),
      );
      return c.json(report);
    } catch (error) {
      if (error instanceof RateLimitedUpstream) return c.json({ error: "busy_try_later" }, 503);
      throw error;
    }
  });

  // ---- E-mail breach check (Have I Been Pwned) ---------------------------------------------
  app.post("/v1/breach/email", async (c) => {
    if (!config.hibpApiKey) return c.json({ error: "not_configured" }, 503);
    const blocked = await limited(c, "email", true);
    if (blocked) return blocked;
    const input = await parse(c, z.object({ email: z.email().max(254) }));
    if (!input) return c.json({ error: "invalid_request" }, 400);
    // Deliberately not cached and not logged, so no e-mail address is ever written to storage.
    const breaches = await breachesForEmail(fetchFn, config.hibpApiKey, input.email.toLowerCase());
    return c.json({ breaches });
  });

  // ---- Community scam-number reports -------------------------------------------------------
  app.get("/v1/numbers/:hash", async (c) => {
    const hash = c.req.param("hash").toLowerCase();
    if (!HEX64.test(hash)) return c.json({ error: "invalid_request" }, 400);
    const blocked = await limited(c, "numbers");
    if (blocked) return blocked;
    const rows = await db.all<{ category: string; n: number; last: number }>(
      "SELECT category, COUNT(*) AS n, MAX(created_at) AS last FROM number_reports WHERE number_hash = ? GROUP BY category",
      [hash],
    );
    const categories = Object.fromEntries(rows.map((r) => [r.category, Number(r.n)]));
    const reports = rows.reduce((sum, r) => sum + Number(r.n), 0);
    const lastReportedAt = rows.length ? Math.max(...rows.map((r) => Number(r.last))) : null;
    return c.json({ reports, categories, lastReportedAt });
  });

  app.post("/v1/numbers/report", async (c) => {
    const installId = c.req.header("X-Install-Id");
    if (!installId || !UUID.test(installId)) return c.json({ error: "install_id_required" }, 400);
    const blocked = await limited(c, "report", true);
    if (blocked) return blocked;
    const input = await parse(c, z.object({ numberHash: z.string().toLowerCase().regex(HEX64), category: z.enum(NUMBER_CATEGORIES) }));
    if (!input) return c.json({ error: "invalid_request" }, 400);
    const reporter = await sha256Hex(`reporter:${installId.toLowerCase()}`);
    await db.run(
      "INSERT INTO number_reports (number_hash, reporter_hash, category, created_at) VALUES (?, ?, ?, ?) " +
        "ON CONFLICT (number_hash, reporter_hash) DO UPDATE SET category = excluded.category, created_at = excluded.created_at",
      [input.numberHash, reporter, input.category, nowSeconds()],
    );
    return c.json({ ok: true });
  });

  // ---- Regional scam alerts ----------------------------------------------------------------
  app.get("/v1/alerts", async (c) => {
    const region = (c.req.query("region") ?? "GLOBAL").toUpperCase();
    if (!/^[A-Z]{2}$|^GLOBAL$/.test(region)) return c.json({ error: "invalid_request" }, 400);
    const since = Number.parseInt(c.req.query("since") ?? "0", 10) || 0;
    const alerts = await db.all(
      "SELECT id, region, title, body, severity, link, created_at AS createdAt FROM scam_alerts " +
        "WHERE region IN (?, 'GLOBAL') AND id > ? ORDER BY id DESC LIMIT 50",
      [region, since],
    );
    return c.json({ alerts });
  });

  function isAdmin(c: Context): boolean {
    const header = c.req.header("Authorization") ?? "";
    return Boolean(config.adminToken) && header.startsWith("Bearer ") && safeEqual(header.slice(7), config.adminToken!);
  }

  const alertSchema = z.object({
    region: z.string().toUpperCase().regex(/^[A-Z]{2}$|^GLOBAL$/),
    title: z.string().min(3).max(120),
    body: z.string().min(3).max(1000),
    severity: z.enum(ALERT_SEVERITIES).default("warning"),
    link: z.url({ protocol: /^https$/ }).max(500).optional(),
    push: z.boolean().default(true),
  });

  app.post("/v1/admin/alerts", async (c) => {
    if (!isAdmin(c)) return c.json({ error: "unauthorized" }, 401);
    const input = await parse(c, alertSchema);
    if (!input) return c.json({ error: "invalid_request" }, 400);
    const row = await db.first<{ id: number }>(
      "INSERT INTO scam_alerts (region, title, body, severity, link, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
      [input.region, input.title, input.body, input.severity, input.link ?? null, nowSeconds()],
    );
    let pushed = false;
    if (input.push && push && row) {
      try {
        await push.sendToTopic(`alerts-${input.region.toLowerCase()}`, input.title, input.body, { alertId: String(row.id) });
        pushed = true;
      } catch (error) {
        log(`Push failed: ${(error as Error).message}`);
      }
    }
    return c.json({ id: row?.id, pushed }, 201);
  });

  app.delete("/v1/admin/alerts/:id", async (c) => {
    if (!isAdmin(c)) return c.json({ error: "unauthorized" }, 401);
    const result = await db.run("DELETE FROM scam_alerts WHERE id = ?", [Number.parseInt(c.req.param("id"), 10) || 0]);
    return c.json({ deleted: result.changes });
  });

  // ---- Optional AI analysis ----------------------------------------------------------------
  app.post("/v1/ai/analyze", async (c) => {
    if (!ai) return c.json({ error: "not_configured" }, 503);
    const blocked = await limited(c, "ai", true);
    if (blocked) return blocked;
    const input = await parse(c, z.object({ text: z.string().min(5).max(2000) }));
    if (!input) return c.json({ error: "invalid_request" }, 400);
    // The text is already redacted on the phone. It is sent to the model and never stored or logged.
    const verdict = await ai.analyze(input.text);
    return c.json(verdict);
  });

  // ---- End-to-end encrypted backup ---------------------------------------------------------
  async function backupAuth(c: Context): Promise<{ id: string; tokenHash: string } | null> {
    const id = c.req.param("id")?.toLowerCase() ?? "";
    const header = c.req.header("Authorization") ?? "";
    if (!HEX64.test(id) || !header.startsWith("Bearer ")) return null;
    const token = header.slice(7);
    if (!HEX64.test(token)) return null;
    return { id, tokenHash: await sha256Hex(`backup-token:${token}`) };
  }

  app.put("/v1/backup/:id", async (c) => {
    const auth = await backupAuth(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const blocked = await limited(c, "backup");
    if (blocked) return blocked;
    const input = await parse(c, z.object({ ciphertext: z.base64().min(16).max(MAX_BACKUP_CHARS) }));
    if (!input) return c.json({ error: "invalid_request" }, 400);
    const existing = await db.first<{ token_hash: string }>("SELECT token_hash FROM backups WHERE backup_id = ?", [auth.id]);
    if (existing && !safeEqual(existing.token_hash, auth.tokenHash)) return c.json({ error: "unauthorized" }, 401);
    const now = nowSeconds();
    await db.run(
      "INSERT INTO backups (backup_id, token_hash, ciphertext, updated_at) VALUES (?, ?, ?, ?) " +
        "ON CONFLICT (backup_id) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
      [auth.id, auth.tokenHash, input.ciphertext, now],
    );
    return c.json({ ok: true, updatedAt: now });
  });

  app.get("/v1/backup/:id", async (c) => {
    const auth = await backupAuth(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const blocked = await limited(c, "backup");
    if (blocked) return blocked;
    const row = await db.first<{ token_hash: string; ciphertext: string; updated_at: number }>(
      "SELECT token_hash, ciphertext, updated_at FROM backups WHERE backup_id = ?",
      [auth.id],
    );
    if (!row || !safeEqual(row.token_hash, auth.tokenHash)) return c.json({ error: "not_found" }, 404);
    return c.json({ ciphertext: row.ciphertext, updatedAt: Number(row.updated_at) });
  });

  app.delete("/v1/backup/:id", async (c) => {
    const auth = await backupAuth(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const result = await db.run("DELETE FROM backups WHERE backup_id = ? AND token_hash = ?", [auth.id, auth.tokenHash]);
    return c.json({ deleted: result.changes > 0 });
  });

  app.notFound((c) => c.json({ error: "not_found" }, 404));
  return app;
}
