/**
 * The only storage interface the API uses. Two adapters ship: Cloudflare D1 (d1.ts) and
 * SQLite through node:sqlite (sqlite.ts). Moving to another SQL database means writing one
 * more adapter with these three methods.
 */
export type SqlValue = string | number | null;

export interface Db {
  all<T>(sql: string, params?: SqlValue[]): Promise<T[]>;
  first<T>(sql: string, params?: SqlValue[]): Promise<T | null>;
  run(sql: string, params?: SqlValue[]): Promise<{ changes: number }>;
}
