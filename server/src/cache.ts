import type { Db } from "./storage/db.ts";
import { nowSeconds } from "./util.ts";

export async function cached<T>(db: Db, key: string, ttlSeconds: number, load: () => Promise<T>): Promise<T> {
  const hit = await db.first<{ value: string }>(
    "SELECT value FROM lookup_cache WHERE cache_key = ? AND expires_at > ?",
    [key, nowSeconds()],
  );
  if (hit) return JSON.parse(hit.value) as T;
  const value = await load();
  await db.run(
    "INSERT INTO lookup_cache (cache_key, value, expires_at) VALUES (?, ?, ?) " +
      "ON CONFLICT (cache_key) DO UPDATE SET value = excluded.value, expires_at = excluded.expires_at",
    [key, JSON.stringify(value), nowSeconds() + ttlSeconds],
  );
  return value;
}

export async function cleanup(db: Db): Promise<void> {
  const now = nowSeconds();
  await db.run("DELETE FROM lookup_cache WHERE expires_at <= ?", [now]);
  await db.run("DELETE FROM rate_limits WHERE window_start < ?", [now - 2 * 86_400]);
}
