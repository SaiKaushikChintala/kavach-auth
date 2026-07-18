// lib/auth/pkce.ts
// RFC 7636 PKCE + state for OAuth 2.0
//
// Flow:
//   1. Before redirect: generate state + PKCE pair, store both in cookies
//   2. On redirect to provider: send state + code_challenge
//   3. On callback: validate state matches cookie, retrieve verifier from cookie
//   4. Exchange code: send verifier — provider hashes it and compares to challenge

import { OAuthStateError } from "./types"
import { getCookies } from "./cookies"

// ─── Helpers ──────────────────────────────────────────────────────────────────

const randomHex = (bytes: number): string => {
  const arr = crypto.getRandomValues(new Uint8Array(bytes))
  return Array.from(arr, b => b.toString(16).padStart(2, "0")).join("")
}

// ─── State ────────────────────────────────────────────────────────────────────

export const generateState = (): string => randomHex(32)

// ─── PKCE ─────────────────────────────────────────────────────────────────────

export const generatePKCE = async (): Promise<{
  verifier: string
  challenge: string
}> => {
  const verifier = randomHex(48)  // 96 char hex — well above 43 char minimum

  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier)
  )

  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")

  return { verifier, challenge }
}

// ─── Cookie Storage ───────────────────────────────────────────────────────────
// Short-lived (10 min), httpOnly, SameSite=Lax so they survive the redirect

export type OAuthIntent = "signin" | "signup" | "link"

export const storeOAuthCookies = (
  response: Response,
  state: string,
  verifier: string,
  provider: string,
  intent: OAuthIntent
): void => {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : ""
  const base = `HttpOnly; Path=/; SameSite=Lax; Max-Age=600${secure}`

  response.headers.append("Set-Cookie", `kavach-oauth-state=${state}; ${base}`)
  response.headers.append("Set-Cookie", `kavach-oauth-verifier=${verifier}; ${base}`)
  response.headers.append("Set-Cookie", `kavach-oauth-provider=${provider}; ${base}`)
  response.headers.append("Set-Cookie", `kavach-oauth-intent=${intent}; ${base}`)
}

export const clearOAuthCookies = (response: Response): void => {
  const base = "HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
  response.headers.append("Set-Cookie", `kavach-oauth-state=; ${base}`)
  response.headers.append("Set-Cookie", `kavach-oauth-verifier=; ${base}`)
  response.headers.append("Set-Cookie", `kavach-oauth-provider=; ${base}`)
  response.headers.append("Set-Cookie", `kavach-oauth-intent=; ${base}`)
}

// ─── Validation ───────────────────────────────────────────────────────────────

export const validateState = (request: Request, returnedState: string): void => {
  const cookies = getCookies(request)
  const storedState = cookies["kavach-oauth-state"]

  if (!storedState || storedState !== returnedState) {
    throw new OAuthStateError()
  }
}

export const getStoredVerifier = (request: Request): string => {
  const cookies = getCookies(request)
  const verifier = cookies["kavach-oauth-verifier"]
  if (!verifier) throw new Error("PKCE verifier cookie missing")
  return verifier
}

// Defaults to "signin" — e.g. a raw /callback hit with no prior /oauth/[provider]
// redirect (missing or expired cookie) should not be treated as a signup or link
export const getStoredIntent = (request: Request): OAuthIntent => {
  const cookies = getCookies(request)
  const intent = cookies["kavach-oauth-intent"]
  if (intent === "signup") return "signup"
  if (intent === "link") return "link"
  return "signin"
}
