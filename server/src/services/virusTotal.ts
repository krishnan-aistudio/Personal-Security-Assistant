import type { Fetch } from "../util.ts";

export interface FileReputation {
  found: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  lastAnalysisDate: number | null;
  threatLabel: string | null;
}

/** VirusTotal file report by SHA-256. Only the hash of the app's APK is sent, never the file. */
export async function fileReport(fetchFn: Fetch, apiKey: string, sha256: string): Promise<FileReputation> {
  const response = await fetchFn(`https://www.virustotal.com/api/v3/files/${sha256}`, {
    headers: { "x-apikey": apiKey, accept: "application/json" },
  });
  if (response.status === 404) {
    return { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, lastAnalysisDate: null, threatLabel: null };
  }
  if (response.status === 429) throw new RateLimitedUpstream();
  if (!response.ok) throw new Error(`VirusTotal returned ${response.status}`);
  const body = (await response.json()) as {
    data?: {
      attributes?: {
        last_analysis_stats?: Record<string, number>;
        last_analysis_date?: number;
        popular_threat_classification?: { suggested_threat_label?: string };
      };
    };
  };
  const attributes = body.data?.attributes ?? {};
  const stats = attributes.last_analysis_stats ?? {};
  return {
    found: true,
    malicious: stats.malicious ?? 0,
    suspicious: stats.suspicious ?? 0,
    harmless: stats.harmless ?? 0,
    undetected: stats.undetected ?? 0,
    lastAnalysisDate: attributes.last_analysis_date ?? null,
    threatLabel: attributes.popular_threat_classification?.suggested_threat_label ?? null,
  };
}

export class RateLimitedUpstream extends Error {
  constructor() {
    super("Upstream rate limit reached");
  }
}
