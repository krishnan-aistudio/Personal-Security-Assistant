/** Runtime configuration. Every third-party key is optional: a missing key turns that feature off. */
export interface Config {
  safeBrowsingApiKey?: string;
  urlhausAuthKey?: string;
  virusTotalApiKey?: string;
  hibpApiKey?: string;
  anthropicApiKey?: string;
  aiModel: string;
  fcmServiceAccountJson?: string;
  adminToken?: string;
  dailyLimitDefault: number;
  dailyLimitExpensive: number;
}

export type EnvLike = Record<string, unknown>;

function str(env: EnvLike, name: string): string | undefined {
  const value = env[name];
  return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
}

function int(env: EnvLike, name: string, fallback: number): number {
  const parsed = Number.parseInt(str(env, name) ?? "", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function loadConfig(env: EnvLike): Config {
  return {
    safeBrowsingApiKey: str(env, "SAFE_BROWSING_API_KEY"),
    urlhausAuthKey: str(env, "URLHAUS_AUTH_KEY"),
    virusTotalApiKey: str(env, "VIRUSTOTAL_API_KEY"),
    hibpApiKey: str(env, "HIBP_API_KEY"),
    anthropicApiKey: str(env, "ANTHROPIC_API_KEY"),
    aiModel: str(env, "AI_MODEL") ?? "claude-opus-5-5",
    fcmServiceAccountJson: str(env, "FCM_SERVICE_ACCOUNT_JSON"),
    adminToken: str(env, "ADMIN_TOKEN"),
    dailyLimitDefault: int(env, "DAILY_LIMIT_DEFAULT", 300),
    dailyLimitExpensive: int(env, "DAILY_LIMIT_EXPENSIVE", 20),
  };
}
