import type { Db } from "./storage/db.ts";
import { nowSeconds } from "./util.ts";

/** Fixed daily window. Returns true when the request is allowed. */
export async function allow(db: Db, bucket: string, limit: number): Promise<boolean> {
  const windowStart = nowSeconds() - (nowSeconds() % 86_400);
  const row = await db.first<{ count: number }>(
    "INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1) " +
      "ON CONFLICT (bucket, window_start) DO UPDATE SET count = rate_limits.count + 1 RETURNING count",
    [bucket, windowStart],
  );
  return (row?.count ?? 1) <= limit;
}
