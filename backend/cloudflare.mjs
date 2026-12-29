import { DurableObject } from "cloudflare:workers";
import { reserve, pause } from "./limiter.mjs";
export { default } from "./worker.mjs";

// RPC only. The public fetch handler cannot set counters or select credentials.
export class RateLimiter extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(
      "CREATE TABLE IF NOT EXISTS budget (id INTEGER PRIMARY KEY, state TEXT NOT NULL)",
    );
  }
  update(change) {
    const row = this.sql
      .exec("SELECT state FROM budget WHERE id=1")
      .toArray()[0];
    const state = row ? JSON.parse(row.state) : {};
    const result = change(state);
    const encoded = JSON.stringify(state);
    if (encoded !== row?.state)
      this.sql.exec("INSERT OR REPLACE INTO budget VALUES (1, ?)", encoded);
    return result;
  }
  reserve(provider, slots) {
    return this.update((state) => reserve(state, provider, slots, Date.now()));
  }
  pause(slot, reason, until) {
    return this.update((state) => pause(state, slot, reason, until));
  }
}
