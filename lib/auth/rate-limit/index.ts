// lib/auth/rate-limit/index.ts
// Enforcement helper + sensible defaults. Rate limiting protects the expensive
// and abusable auth routes (sign-in runs a 64 MB Argon2 hash per attempt) and
// runs BEFORE that work, so a flood is rejected by a cheap counter check.
//
// ─── Using a different store ────────────────────────────────────────────────
// Any function matching RateLimiter works. To use Upstash Redis on serverless:
//
//   import { Ratelimit } from "@upstash/ratelimit"
//   import { Redis } from "@upstash/redis"
//   import type { RateLimiter } from "@/lib/auth"
//
//   export const upstashRateLimiter = (): RateLimiter => {
//     const redis = Redis.fromEnv()
//     return async (key, rule) => {
//       const rl = new Ratelimit({
//         redis,
//         limiter: Ratelimit.fixedWindow(rule.limit, `${rule.windowSec} s`),
//         prefix: "kavach-rl",
//       })
//       const { success, reset } = await rl.limit(key)
//       return { success, retryAfter: success ? 0 : Math.ceil((reset - Date.now()) / 1000) }
//     }
//   }
//
// then: rateLimit: { limiter: upstashRateLimiter() }

import { RateLimitError } from "../errors"
import { KavachConfig, RateLimitAction, RateLimitResult, RateLimitRule } from "../types"

export { memoryRateLimiter } from "./memory"
export { databaseRateLimiter } from "./database"

// Per-action defaults. Override any of them via config.rateLimit.rules.
export const DEFAULT_RULES: Record<RateLimitAction, RateLimitRule> = {
  signin: { limit: 10, windowSec: 300 },   // 10 attempts / 5 min
  signup: { limit: 5, windowSec: 3600 },   // 5 / hour — curb mass account creation
  email: { limit: 5, windowSec: 3600 },    // 5 / hour — on top of the 60s per-user cooldown
}

// Checks per-IP and (when known) per-account counters; the first to trip
// throws RateLimitError (429). A limiter backend error fails OPEN — a rate
// limiter hiccup must never lock everyone out of signing in.
export const enforceRateLimit = async (
  config: KavachConfig,
  action: RateLimitAction,
  keys: { ip: string | null; email?: string | null }
): Promise<void> => {
  const rl = config.rateLimit
  if (!rl) return

  const rule = rl.rules?.[action] ?? DEFAULT_RULES[action]

  const identifiers: string[] = []
  if (keys.ip) identifiers.push(`${action}:ip:${keys.ip}`)
  if (keys.email) identifiers.push(`${action}:email:${keys.email.trim().toLowerCase()}`)

  for (const id of identifiers) {
    let result: RateLimitResult
    try {
      result = await rl.limiter(id, rule)
    } catch (err) {
      console.error("[kavach] rate limiter error (allowing request):", err)
      continue
    }
    if (!result.success) {
      throw new RateLimitError(
        `Too many attempts — try again in ${result.retryAfter} seconds`
      )
    }
  }
}
