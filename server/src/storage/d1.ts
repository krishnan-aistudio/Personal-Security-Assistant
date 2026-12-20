import type { Db, SqlValue } from "./db.ts";

export function d1Db(d1: D1Database): Db {
  return {
    async all<T>(sql: string, params: SqlValue[] = []) {
      const result = await d1.prepare(sql).bind(...params).all<T>();
      return result.results;
    },
    async first<T>(sql: string, params: SqlValue[] = []) {
      return (await d1.prepare(sql).bind(...params).first<T>()) ?? null;
    },
    async run(sql: string, params: SqlValue[] = []) {
      const result = await d1.prepare(sql).bind(...params).run();
      return { changes: result.meta.changes ?? 0 };
    },
  };
}
