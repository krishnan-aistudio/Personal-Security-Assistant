import type { Fetch } from "../util.ts";

export interface UrlhausHostResult {
  listed: boolean;
  onlineUrls: number;
  totalUrls: number;
  tags: string[];
}

/** abuse.ch URLhaus host lookup: is this domain currently distributing malware? Only the host is sent. */
export async function lookupHost(fetchFn: Fetch, authKey: string, host: string): Promise<UrlhausHostResult> {
  const response = await fetchFn("https://urlhaus-api.abuse.ch/v1/host/", {
    method: "POST",
    headers: { "Auth-Key": authKey, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ host }).toString(),
  });
  if (!response.ok) throw new Error(`URLhaus returned ${response.status}`);
  const body = (await response.json()) as {
    query_status?: string;
    url_count?: string | number;
    urls?: { url_status?: string; tags?: string[] | null }[];
  };
  if (body.query_status !== "ok") return { listed: false, onlineUrls: 0, totalUrls: 0, tags: [] };
  const urls = body.urls ?? [];
  const online = urls.filter((u) => u.url_status === "online").length;
  const tags = [...new Set(urls.flatMap((u) => u.tags ?? []))].slice(0, 10);
  return { listed: online > 0, onlineUrls: online, totalUrls: Number(body.url_count ?? urls.length), tags };
}
