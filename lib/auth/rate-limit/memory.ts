// lib/auth/rate-limit/memory.ts
// In-memory fixed-window rate limiter. Zero dependencies, instant to use.
//
// Caveat: state lives in the process. On serverless (Vercel), each function
// instance keeps its own counters and they reset on cold start, so limits are
// only approximate there — good enough for dev and single-node/VPS deploys,
// but use databaseRateLimiter (or Upstash) on serverless for hard guarantees.

import { RateLimiter } from "../types"

export const memoryRateLimiter = (): RateLimiter => {
  const buckets = new Map<string, { count: number; resetAt: number }>()

  return async (key, rule) => {
    const now = Date.now()
    const windowMs = rule.windowSec * 1000

    let bucket = buckets.get(key)
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs }
      buckets.set(key, bucket)
    }
    bucket.count++

    // Opportunistic sweep so the map can't grow unbounded under attack.
    if (buckets.size > 10_000) {
      for (const [k, v] of buckets) if (v.resetAt <= now) buckets.delete(k)
    }

    const success = bucket.count <= rule.limit
    return {
      success,
      retryAfter: success ? 0 : Math.ceil((bucket.resetAt - now) / 1000),
    }
  }
}
