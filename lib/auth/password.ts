// lib/auth/password.ts
// Argon2id — OWASP recommended, memory-hard
// NOTE: runs on Node.js only (not Edge) — password routes don't need Edge

import argon2 from "argon2"
import { WeakPasswordError } from "./errors"

const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 65536,  // 64 MB — makes GPU cracking expensive
  timeCost: 3,        // 3 iterations
  parallelism: 4,
}

// ─── Strength Policy ────────────────────────────────────────────────────────
// Enforced server-side so a client that skips validation still can't set a
// trivial password. Keep this the single source of truth — sign-up, reset,
// and update-password all call it. Tighten as your threat model requires.

export const MIN_PASSWORD_LENGTH = 8

export const assertPasswordStrength = (password: unknown): void => {
  if (typeof password !== "string" || password.length < MIN_PASSWORD_LENGTH) {
    throw new WeakPasswordError(
      `Password must be at least ${MIN_PASSWORD_LENGTH} characters`
    )
  }
}

export const hashPassword = async (password: string): Promise<string> => {
  return argon2.hash(password, ARGON2_OPTIONS)
}

export const verifyPassword = async (
  plain: string,
  hash: string
): Promise<boolean> => {
  try {
    // argon2.verify uses constant-time comparison internally
    return await argon2.verify(hash, plain, ARGON2_OPTIONS)
  } catch {
    // never throw — always return false on error so callers
    // can't distinguish "hash malformed" from "wrong password"
    return false
  }
}
