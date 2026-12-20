import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import type { Db, SqlValue } from "./db.ts";

/** SQLite adapter for self-hosting on Node.js 22.5+ (no native modules needed). */
export function sqliteDb(path: string, schemaSql?: string): Db {
  const db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL;");
  if (schemaSql) db.exec(schemaSql);
  return {
    async all<T>(sql: string, params: SqlValue[] = []) {
      return db.prepare(sql).all(...params) as T[];
    },
    async first<T>(sql: string, params: SqlValue[] = []) {
      return (db.prepare(sql).get(...params) as T | undefined) ?? null;
    },
    async run(sql: string, params: SqlValue[] = []) {
      const result = db.prepare(sql).run(...params);
      return { changes: Number(result.changes) };
    },
  };
}

export function readSchema(path: string): string {
  return readFileSync(path, "utf8");
}
