// lib/auth/rate-limit/database.ts
// Database-backed fixed-window rate limiter. Reuses your auth database through
// the adapter — no extra dependency, and correct across serverless instances
// (the counter is a single atomic upsert). This is the default in the template.

import { AuthAdapter, RateLimiter } from "../types"

export const databaseRateLimiter = (adapter: AuthAdapter): RateLimiter => {
  if (!adapter.incrementRateLimit) {
    throw new Error(
      "databaseRateLimiter: this adapter does not implement incrementRateLimit — " +
        "use memoryRateLimiter() or a custom limiter instead"
    )
  }
  const increment = adapter.incrementRateLimit

  return async (key, rule) => {
    const { count, resetAt } = await increment(key, rule.windowSec)
    const success = count <= rule.limit
    return {
      success,
      retryAfter: success ? 0 : Math.max(1, Math.ceil((resetAt.getTime() - Date.now()) / 1000)),
    }
  }
}
