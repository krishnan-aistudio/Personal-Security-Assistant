import type { Fetch } from "../util.ts";

export interface FullHashMatch {
  /** Base64 SHA-256 of a URL expression. The phone compares it with its own full hashes. */
  fullHash: string;
  threatTypes: string[];
}

/**
 * Google Safe Browsing v5 hash search. Only 4-byte hash prefixes leave the phone, so neither this
 * server nor Google learns which URL was checked. Returns every full hash that shares a prefix.
 */
export async function searchHashes(fetchFn: Fetch, apiKey: string, prefixes: string[]): Promise<{ matches: FullHashMatch[]; cacheSeconds: number }> {
  const url = new URL("https://safebrowsing.googleapis.com/v5/hashes:search");
  url.searchParams.set("key", apiKey);
  url.searchParams.set("alt", "json");
  for (const prefix of prefixes) url.searchParams.append("hashPrefixes", toStandardBase64(prefix));
  const response = await fetchFn(url, { headers: { "User-Agent": "CyberShield-Server/1.0" } });
  if (!response.ok) throw new Error(`Safe Browsing returned ${response.status}`);
  const body = (await response.json()) as {
    fullHashes?: { fullHash?: string; fullHashDetails?: { threatType?: string }[] }[];
    cacheDuration?: string;
  };
  const matches = (body.fullHashes ?? [])
    .filter((entry) => typeof entry.fullHash === "string")
    .map((entry) => ({
      fullHash: entry.fullHash as string,
      threatTypes: [...new Set((entry.fullHashDetails ?? []).map((d) => d.threatType ?? "THREAT_TYPE_UNSPECIFIED"))],
    }));
  const seconds = Number.parseFloat((body.cacheDuration ?? "300s").replace("s", ""));
  return { matches, cacheSeconds: Number.isFinite(seconds) ? Math.max(60, Math.min(seconds, 3600)) : 300 };
}

function toStandardBase64(value: string): string {
  const standard = value.replace(/-/g, "+").replace(/_/g, "/");
  return standard.length % 4 === 0 ? standard : standard + "=".repeat(4 - (standard.length % 4));
}
