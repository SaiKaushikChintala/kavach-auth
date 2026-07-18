// lib/auth/verification-token.ts
// Shared infrastructure for email verification and password reset
//
// Flow for both:
//   1. Generate random token
//   2. Hash it — store only the hash in DB (raw token is like a password)
//   3. Send raw token in the URL to the user's email
//   4. On callback — hash the incoming token, compare to DB hash

import { RateLimitError } from "./errors"

// ─── Generate ─────────────────────────────────────────────────────────────────

export const generateToken = (): string => {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")
}

// ─── Hash ─────────────────────────────────────────────────────────────────────
// SHA-256 — fast is fine here, this isn't a password
// The token is already 256 bits of entropy, no need for Argon2

export const hashToken = async (token: string): Promise<string> => {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  )
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("")
}

// ─── Expiry Helpers ───────────────────────────────────────────────────────────

export const expiresIn = (minutes: number): Date =>
  new Date(Date.now() + minutes * 60 * 1000)

export const TOKEN_EXPIRY = {
  emailVerification: 60 * 24,  // 24 hours
  passwordReset: 60,            // 1 hour — shorter, more sensitive
  emailChange: 60,              // 1 hour — changes the account's identity key
} as const

// ─── Resend Cooldown ──────────────────────────────────────────────────────────
// Per-user cooldown — doesn't matter how many IPs the attacker uses
// If lastSentAt is within the cooldown window, reject the resend

export const RESEND_COOLDOWN_SECONDS = 60  // 1 minute between sends

export const checkResendCooldown = (lastSentAt: Date): void => {
  const secondsSinceLastSend = (Date.now() - lastSentAt.getTime()) / 1000
  if (secondsSinceLastSend < RESEND_COOLDOWN_SECONDS) {
    const waitSeconds = Math.ceil(RESEND_COOLDOWN_SECONDS - secondsSinceLastSend)
    throw new RateLimitError(`Please wait ${waitSeconds} seconds before requesting another email`)
  }
}
