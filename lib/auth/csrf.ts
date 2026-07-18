// lib/auth/csrf.ts
// Double-submit cookie pattern
//
// Flow:
//   1. On page load, server sets kavach-csrf cookie (readable by JS)
//   2. Client reads cookie, sends it as X-CSRF-Token header on every mutation
//   3. Server compares header vs cookie — attacker can't read the cookie cross-origin
//      so they can't forge the header even if they trigger the request

import { getCookies } from "./cookies"
import { ForbiddenError } from "./errors"

// ─── Generate ─────────────────────────────────────────────────────────────────

export const generateCsrfToken = (): string => {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")
}

// ─── Set Cookie ───────────────────────────────────────────────────────────────

export const setCsrfCookie = (response: Response, token: string): void => {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : ""
  // NOT httpOnly — JS must read this to put it in the header
  response.headers.append(
    "Set-Cookie",
    `kavach-csrf=${token}; Path=/; SameSite=Strict; Max-Age=3600${secure}`
  )
}

// ─── Validate ─────────────────────────────────────────────────────────────────

const constantTimeEqual = (a: string, b: string): boolean => {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  }
  return diff === 0
}

export const validateCsrfToken = (request: Request): void => {
  // Skip for GET/HEAD/OPTIONS — they must be safe (idempotent)
  const safe = ["GET", "HEAD", "OPTIONS"]
  if (safe.includes(request.method)) return

  const cookies = getCookies(request)
  const cookieToken = cookies["kavach-csrf"]
  const headerToken = request.headers.get("x-csrf-token")

  if (!cookieToken || !headerToken || !constantTimeEqual(cookieToken, headerToken)) {
    throw new ForbiddenError("CSRF validation failed")
  }
}

// ─── Origin Check ─────────────────────────────────────────────────────────────

// Parse a URL down to its origin (scheme://host[:port]); returns null if the
// value isn't a valid absolute URL.
const toOrigin = (value: string): string | null => {
  try {
    return new URL(value).origin
  } catch {
    return null
  }
}

export const verifyOrigin = (request: Request, allowedOrigins: string[]): void => {
  const safe = ["GET", "HEAD", "OPTIONS"]
  if (safe.includes(request.method)) return

  // Origin is just scheme://host[:port]; Referer carries a path, so reduce both
  // to their origin before comparing.
  const raw = request.headers.get("origin") ?? request.headers.get("referer")
  if (!raw) throw new ForbiddenError("Missing origin")

  const origin = toOrigin(raw)
  if (!origin) throw new ForbiddenError(`Invalid origin: ${raw}`)

  // Exact origin match — NOT startsWith, which would let
  // https://app.com.evil.com pass a check for https://app.com.
  const allowed = allowedOrigins.some(o => (toOrigin(o) ?? o) === origin)
  if (!allowed) throw new ForbiddenError(`Origin not allowed: ${origin}`)
}
