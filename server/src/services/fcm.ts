import type { Fetch } from "../util.ts";

interface ServiceAccount {
  project_id: string;
  client_email: string;
  private_key: string;
}

export interface PushSender {
  sendToTopic(topic: string, title: string, body: string, data: Record<string, string>): Promise<void>;
}

/**
 * Firebase Cloud Messaging HTTP v1, using a service-account key and Web Crypto only, so it runs on
 * Cloudflare Workers and Node.js alike. Alerts go to a topic per region: no device tokens are stored.
 */
export function fcmSender(fetchFn: Fetch, serviceAccountJson: string): PushSender {
  const account = JSON.parse(serviceAccountJson) as ServiceAccount;
  let token: { value: string; expiresAt: number } | null = null;

  async function accessToken(): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    if (token && token.expiresAt - 60 > now) return token.value;
    const assertion = await signJwt(account, now);
    const response = await fetchFn("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }).toString(),
    });
    if (!response.ok) throw new Error(`Google OAuth returned ${response.status}`);
    const body = (await response.json()) as { access_token: string; expires_in: number };
    token = { value: body.access_token, expiresAt: now + body.expires_in };
    return token.value;
  }

  return {
    async sendToTopic(topic, title, body, data) {
      const response = await fetchFn(`https://fcm.googleapis.com/v1/projects/${account.project_id}/messages:send`, {
        method: "POST",
        headers: { Authorization: `Bearer ${await accessToken()}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          message: { topic, notification: { title, body }, data, android: { priority: "high" } },
        }),
      });
      if (!response.ok) throw new Error(`FCM returned ${response.status}`);
    },
  };
}

async function signJwt(account: ServiceAccount, now: number): Promise<string> {
  const header = { alg: "RS256", typ: "JWT" };
  const claims = {
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  };
  const unsigned = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
  const pem = account.private_key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
  return `${unsigned}.${b64url(new Uint8Array(signature))}`;
}

function b64url(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
