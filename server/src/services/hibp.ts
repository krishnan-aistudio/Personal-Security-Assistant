import type { Fetch } from "../util.ts";

export interface Breach {
  name: string;
  title: string;
  domain: string;
  breachDate: string;
  dataClasses: string[];
}

/**
 * Have I Been Pwned breached-account search. The e-mail address is forwarded once over TLS and is
 * never logged or stored by this server.
 */
export async function breachesForEmail(fetchFn: Fetch, apiKey: string, email: string): Promise<Breach[]> {
  const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`;
  const response = await fetchFn(url, {
    headers: { "hibp-api-key": apiKey, "user-agent": "CyberShield-Server/1.0" },
  });
  if (response.status === 404) return [];
  if (!response.ok) throw new Error(`HIBP returned ${response.status}`);
  const body = (await response.json()) as {
    Name: string;
    Title: string;
    Domain: string;
    BreachDate: string;
    DataClasses: string[];
  }[];
  return body.map((b) => ({
    name: b.Name,
    title: b.Title,
    domain: b.Domain,
    breachDate: b.BreachDate,
    dataClasses: b.DataClasses ?? [],
  }));
}
