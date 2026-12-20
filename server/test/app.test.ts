import { beforeEach, describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { createApp, type AppDeps } from "../src/app.ts";
import { loadConfig } from "../src/config.ts";
import type { AiAnalyzer } from "../src/services/ai.ts";
import type { PushSender } from "../src/services/fcm.ts";
import { sqliteDb } from "../src/storage/sqlite.ts";

const schema = readFileSync(new URL("../schema.sql", import.meta.url), "utf8");
const INSTALL = "123e4567-e89b-42d3-a456-426614174000";
const OTHER_INSTALL = "123e4567-e89b-42d3-a456-426614174001";
const HASH = "a".repeat(64);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type JsonResponse = Omit<Response, "json"> & { json(): Promise<any> };
type FetchMock = ReturnType<typeof vi.fn<typeof fetch>>;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function setup(env: Record<string, string> = {}, extra: Partial<AppDeps> = {}) {
  const fetchMock: FetchMock = vi.fn<typeof fetch>(async () => json({}, 500));
  const db = sqliteDb(":memory:", schema);
  const app = createApp({ db, config: loadConfig(env), fetch: fetchMock, log: () => {}, ai: null, push: null, ...extra });
  const call = (path: string, init: RequestInit & { body?: string } = {}) =>
    app.request(path, {
      ...init,
      headers: { "Content-Type": "application/json", "X-Install-Id": INSTALL, ...(init.headers ?? {}) },
    }) as Promise<JsonResponse>;
  return { app, db, fetchMock, call };
}

describe("health", () => {
  it("reports only configured features", async () => {
    const { call } = setup({ VIRUSTOTAL_API_KEY: "vt" });
    const body = await (await call("/v1/health")).json();
    expect(body.features.appReputation).toBe(true);
    expect(body.features.safeBrowsing).toBe(false);
    expect(body.features.aiAnalysis).toBe(false);
    expect(body.features.scamNumbers).toBe(true);
  });
});

describe("url reputation", () => {
  it("forwards only hash prefixes to Safe Browsing and the host to URLhaus", async () => {
    const { call, fetchMock } = setup({ SAFE_BROWSING_API_KEY: "sb", URLHAUS_AUTH_KEY: "uh" });
    fetchMock.mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith("https://safebrowsing.googleapis.com/")) {
        return json({ fullHashes: [{ fullHash: "FULL", fullHashDetails: [{ threatType: "SOCIAL_ENGINEERING" }] }], cacheDuration: "300s" });
      }
      return json({ query_status: "ok", url_count: "2", urls: [{ url_status: "online", tags: ["phishing"] }, { url_status: "offline" }] });
    });
    const res = await call("/v1/url/reputation", { method: "POST", body: JSON.stringify({ hashPrefixes: ["AAAAAA==", "BBBBBB=="], host: "evil.example" }) });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.safeBrowsing.matches).toEqual([{ fullHash: "FULL", threatTypes: ["SOCIAL_ENGINEERING"] }]);
    expect(body.urlhaus).toMatchObject({ available: true, listed: true, onlineUrls: 1, tags: ["phishing"] });
    const sbUrl = new URL(String(fetchMock.mock.calls[0]![0]));
    expect(sbUrl.searchParams.getAll("hashPrefixes")).toEqual(["AAAAAA==", "BBBBBB=="]);
  });

  it("caches Safe Browsing answers", async () => {
    const { call, fetchMock } = setup({ SAFE_BROWSING_API_KEY: "sb" });
    fetchMock.mockImplementation(async () => json({ fullHashes: [] }));
    const body = JSON.stringify({ hashPrefixes: ["AAAAAA=="] });
    await call("/v1/url/reputation", { method: "POST", body });
    await call("/v1/url/reputation", { method: "POST", body });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("rejects full URLs and oversized prefix lists", async () => {
    const { call } = setup({ SAFE_BROWSING_API_KEY: "sb" });
    const bad = await call("/v1/url/reputation", { method: "POST", body: JSON.stringify({ hashPrefixes: ["https://x.com/a"] }) });
    expect(bad.status).toBe(400);
    const tooMany = await call("/v1/url/reputation", { method: "POST", body: JSON.stringify({ hashPrefixes: Array(31).fill("AAAAAA==") }) });
    expect(tooMany.status).toBe(400);
  });
});

describe("app reputation", () => {
  it("returns VirusTotal stats for a hash", async () => {
    const { call, fetchMock } = setup({ VIRUSTOTAL_API_KEY: "vt" });
    fetchMock.mockResolvedValue(json({ data: { attributes: { last_analysis_stats: { malicious: 3, suspicious: 1, harmless: 50, undetected: 10 } } } }));
    const body = await (await call("/v1/apps/reputation", { method: "POST", body: JSON.stringify({ sha256: HASH }) })).json();
    expect(body).toMatchObject({ found: true, malicious: 3, suspicious: 1 });
  });

  it("reports unknown files as not found", async () => {
    const { call, fetchMock } = setup({ VIRUSTOTAL_API_KEY: "vt" });
    fetchMock.mockResolvedValue(new Response("", { status: 404 }));
    const body = await (await call("/v1/apps/reputation", { method: "POST", body: JSON.stringify({ sha256: HASH }) })).json();
    expect(body.found).toBe(false);
  });

  it("is unavailable without a key", async () => {
    const { call } = setup();
    expect((await call("/v1/apps/reputation", { method: "POST", body: JSON.stringify({ sha256: HASH }) })).status).toBe(503);
  });
});

describe("email breach", () => {
  it("never stores the address", async () => {
    const { call, fetchMock, db } = setup({ HIBP_API_KEY: "hibp" });
    fetchMock.mockResolvedValue(json([{ Name: "Adobe", Title: "Adobe", Domain: "adobe.com", BreachDate: "2013-10-04", DataClasses: ["Passwords"] }]));
    const body = await (await call("/v1/breach/email", { method: "POST", body: JSON.stringify({ email: "Person@Example.com" }) })).json();
    expect(body.breaches[0].name).toBe("Adobe");
    const cache = await db.all<{ value: string }>("SELECT value FROM lookup_cache");
    expect(JSON.stringify(cache)).not.toContain("example.com");
  });
});

describe("scam numbers", () => {
  it("counts one report per install and aggregates categories", async () => {
    const { call } = setup();
    const report = (install: string, category: string) =>
      call("/v1/numbers/report", { method: "POST", headers: { "X-Install-Id": install }, body: JSON.stringify({ numberHash: HASH, category }) });
    expect((await report(INSTALL, "kyc")).status).toBe(200);
    await report(INSTALL, "bank_fraud");
    await report(OTHER_INSTALL, "kyc");
    const body = await (await call(`/v1/numbers/${HASH}`)).json();
    expect(body.reports).toBe(2);
    expect(body.categories).toEqual({ bank_fraud: 1, kyc: 1 });
  });

  it("requires an install id and a known category", async () => {
    const { app, call } = setup();
    const noId = await app.request("/v1/numbers/report", { method: "POST", body: JSON.stringify({ numberHash: HASH, category: "kyc" }) });
    expect(noId.status).toBe(400);
    const badCategory = await call("/v1/numbers/report", { method: "POST", body: JSON.stringify({ numberHash: HASH, category: "x" }) });
    expect(badCategory.status).toBe(400);
  });
});

describe("alerts", () => {
  let push: PushSender & { sent: string[] };
  beforeEach(() => {
    const sent: string[] = [];
    push = { sent, sendToTopic: async (topic) => void sent.push(topic) };
  });

  it("lets only the admin publish, pushes to the region topic and serves regional plus global alerts", async () => {
    const { call } = setup({ ADMIN_TOKEN: "secret-admin-token" }, { push });
    const publish = (token: string, region: string) =>
      call("/v1/admin/alerts", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: JSON.stringify({ region, title: "Fake KYC calls", body: "Banks never ask for your OTP." }),
      });
    expect((await publish("wrong", "IN")).status).toBe(401);
    expect((await publish("secret-admin-token", "IN")).status).toBe(201);
    await publish("secret-admin-token", "GLOBAL");
    await publish("secret-admin-token", "US");
    expect(push.sent).toEqual(["alerts-in", "alerts-global", "alerts-us"]);
    const body = await (await call("/v1/alerts?region=IN")).json();
    expect(body.alerts.map((a: { region: string }) => a.region).sort()).toEqual(["GLOBAL", "IN"]);
    const newer = await (await call(`/v1/alerts?region=IN&since=${body.alerts[0].id}`)).json();
    expect(newer.alerts).toEqual([]);
  });
});

describe("AI analysis", () => {
  it("returns the analyzer verdict", async () => {
    const ai: AiAnalyzer = {
      analyze: async () => ({ verdict: "scam", confidence: "high", tactics: ["false urgency"], explanation: "x", advice: [] }),
    };
    const { call } = setup({}, { ai });
    const body = await (await call("/v1/ai/analyze", { method: "POST", body: JSON.stringify({ text: "Your KYC expires today [LINK:bit.ly]" }) })).json();
    expect(body.verdict).toBe("scam");
  });

  it("is unavailable without a key", async () => {
    const { call } = setup();
    expect((await call("/v1/ai/analyze", { method: "POST", body: JSON.stringify({ text: "hello there" }) })).status).toBe(503);
  });
});

describe("encrypted backup", () => {
  const id = "b".repeat(64);
  const token = "c".repeat(64);
  const auth = { Authorization: `Bearer ${token}` };

  it("stores, returns and deletes ciphertext only for the right token", async () => {
    const { call } = setup();
    const put = await call(`/v1/backup/${id}`, { method: "PUT", headers: auth, body: JSON.stringify({ ciphertext: "QUJDREVGR0hJSktMTU5PUA==" }) });
    expect(put.status).toBe(200);
    const hijack = await call(`/v1/backup/${id}`, { method: "PUT", headers: { Authorization: `Bearer ${"d".repeat(64)}` }, body: JSON.stringify({ ciphertext: "QUJDREVGR0hJSktMTU5PUA==" }) });
    expect(hijack.status).toBe(401);
    const wrongGet = await call(`/v1/backup/${id}`, { headers: { Authorization: `Bearer ${"d".repeat(64)}` } });
    expect(wrongGet.status).toBe(404);
    const get = await (await call(`/v1/backup/${id}`, { headers: auth })).json();
    expect(get.ciphertext).toBe("QUJDREVGR0hJSktMTU5PUA==");
    expect((await (await call(`/v1/backup/${id}`, { method: "DELETE", headers: auth })).json()).deleted).toBe(true);
  });
});

describe("rate limiting", () => {
  it("blocks after the daily limit", async () => {
    const { call } = setup({ DAILY_LIMIT_DEFAULT: "2" });
    expect((await call(`/v1/numbers/${HASH}`)).status).toBe(200);
    expect((await call(`/v1/numbers/${HASH}`)).status).toBe(200);
    expect((await call(`/v1/numbers/${HASH}`)).status).toBe(429);
  });
});
