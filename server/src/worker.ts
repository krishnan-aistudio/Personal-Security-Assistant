import { createApp } from "./app.ts";
import { cleanup } from "./cache.ts";
import { loadConfig } from "./config.ts";
import { d1Db } from "./storage/d1.ts";

/** Cloudflare Workers entry point. Bindings: DB (D1) plus the vars and secrets in wrangler.toml. */
export interface Env {
  DB: D1Database;
  [key: string]: unknown;
}

export default {
  fetch(request: Request, env: Env, ctx: ExecutionContext) {
    const app = createApp({ db: d1Db(env.DB), config: loadConfig(env) });
    return app.fetch(request, env, ctx);
  },
  async scheduled(_event: ScheduledController, env: Env) {
    await cleanup(d1Db(env.DB));
  },
} satisfies ExportedHandler<Env>;
