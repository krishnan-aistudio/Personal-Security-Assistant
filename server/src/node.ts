import { serve } from "@hono/node-server";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createApp } from "./app.ts";
import { cleanup } from "./cache.ts";
import { loadConfig } from "./config.ts";
import { readSchema, sqliteDb } from "./storage/sqlite.ts";

/**
 * Self-hosted entry point: `npm run build:node && npm start` on any machine with Node.js 22.5+.
 * Configuration comes from environment variables with the same names as on Cloudflare.
 */
const here = dirname(fileURLToPath(import.meta.url));
const dbPath = process.env.DATABASE_PATH ?? join(process.cwd(), "cybershield.sqlite");
const db = sqliteDb(dbPath, readSchema(process.env.SCHEMA_PATH ?? join(here, "..", "schema.sql")));
const app = createApp({ db, config: loadConfig(process.env) });
const port = Number.parseInt(process.env.PORT ?? "8787", 10);

setInterval(() => void cleanup(db), 6 * 60 * 60 * 1000).unref();
serve({ fetch: app.fetch, port }, (info) => console.log(`CyberShield API listening on port ${info.port}`));
