// lib/auth/jwt.ts
// RS256 using Web Crypto API — works on Edge, Node, browser
// Asymmetric: private key signs, public key verifies
//
// Key rotation: every token carries a `kid` (key id) derived from the public
// key, and verification runs against a keyset — the current key plus, during
// a rotation window, the previous one:
//
//   KAVACH_PRIVATE_KEY          current private key (signs)
//   KAVACH_PUBLIC_KEY           current public key  (verifies, in JWKS)
//   KAVACH_PUBLIC_KEY_PREVIOUS  optional — the outgoing public key
//
// To rotate with zero user disruption:
//   1. Generate a new keypair
//   2. Move the old KAVACH_PUBLIC_KEY into KAVACH_PUBLIC_KEY_PREVIOUS
//   3. Set the new pair as KAVACH_PRIVATE_KEY / KAVACH_PUBLIC_KEY and deploy
//   4. After 15 minutes (max access-token life) no live token references the
//      old key — unset KAVACH_PUBLIC_KEY_PREVIOUS on the next deploy

import { JWTPayload, SessionExpiredError, UnauthorizedError } from "./types"

// ─── Helpers ──────────────────────────────────────────────────────────────────

const base64url = (input: ArrayBuffer | Uint8Array): string =>
  btoa(String.fromCharCode(...new Uint8Array(input)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")

const base64urlDecode = (input: string): string =>
  atob(input.replace(/-/g, "+").replace(/_/g, "/"))

const encodeJSON = (obj: object): string =>
  base64url(new TextEncoder().encode(JSON.stringify(obj)))

// ─── Key Import ───────────────────────────────────────────────────────────────

const pemToDer = (pem: string, type: "PRIVATE" | "PUBLIC"): Uint8Array<ArrayBuffer> => {
  const clean = pem
    .replace(new RegExp(`-----BEGIN ${type} KEY-----`), "")
    .replace(new RegExp(`-----END ${type} KEY-----`), "")
    .replace(/\s/g, "")
  return Uint8Array.from(atob(clean), c => c.charCodeAt(0))
}

// Caches keyed by PEM content, so swapping the env vars (rotation, tests,
// hot reload) naturally invalidates instead of serving a stale key.
const keyCache = new Map<string, CryptoKey>()
const kidCache = new Map<string, string>()

const importKey = async (pem: string, type: "PRIVATE" | "PUBLIC"): Promise<CryptoKey> => {
  const cached = keyCache.get(pem)
  if (cached) return cached

  const key = await crypto.subtle.importKey(
    type === "PRIVATE" ? "pkcs8" : "spki",
    pemToDer(pem, type),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    type === "PUBLIC", // public keys are extractable for JWKS
    [type === "PRIVATE" ? "sign" : "verify"]
  )
  keyCache.set(pem, key)
  return key
}

// Deterministic key id — first 16 hex chars of SHA-256 over the public key's
// DER bytes. Anyone holding the same public key derives the same kid.
const computeKid = async (publicPem: string): Promise<string> => {
  const cached = kidCache.get(publicPem)
  if (cached) return cached

  const hash = await crypto.subtle.digest("SHA-256", pemToDer(publicPem, "PUBLIC"))
  const kid = Array.from(new Uint8Array(hash).slice(0, 8), b =>
    b.toString(16).padStart(2, "0")
  ).join("")
  kidCache.set(publicPem, kid)
  return kid
}

const getSigningKey = async (): Promise<{ key: CryptoKey; kid: string }> => {
  const privatePem = process.env.KAVACH_PRIVATE_KEY
  const publicPem = process.env.KAVACH_PUBLIC_KEY
  if (!privatePem) throw new Error("KAVACH_PRIVATE_KEY is not set")
  if (!publicPem) throw new Error("KAVACH_PUBLIC_KEY is not set")

  return {
    key: await importKey(privatePem, "PRIVATE"),
    kid: await computeKid(publicPem),
  }
}

// Current key first, previous key (if set) second.
const getVerificationKeys = async (): Promise<{ key: CryptoKey; kid: string; pem: string }[]> => {
  const currentPem = process.env.KAVACH_PUBLIC_KEY
  if (!currentPem) throw new Error("KAVACH_PUBLIC_KEY is not set")

  const pems = [currentPem]
  const previousPem = process.env.KAVACH_PUBLIC_KEY_PREVIOUS
  if (previousPem) pems.push(previousPem)

  return Promise.all(
    pems.map(async pem => ({
      pem,
      key: await importKey(pem, "PUBLIC"),
      kid: await computeKid(pem),
    }))
  )
}

// ─── Sign ─────────────────────────────────────────────────────────────────────

export const signJWT = async (
  payload: Omit<JWTPayload, "iat" | "exp">,
  expiresInSeconds = 900  // 15 minutes
): Promise<string> => {
  const { key, kid } = await getSigningKey()
  const now = Math.floor(Date.now() / 1000)

  const header = encodeJSON({ alg: "RS256", typ: "JWT", kid })
  const body = encodeJSON({ ...payload, iat: now, exp: now + expiresInSeconds })
  const signingInput = `${header}.${body}`

  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput)
  )

  return `${signingInput}.${base64url(sig)}`
}

// ─── Verify ───────────────────────────────────────────────────────────────────

export const verifyJWT = async (token: string): Promise<JWTPayload> => {
  // Every failure below is a 401-class error — a corrupted or hostile cookie
  // must never surface as a 500 from an authenticated endpoint.
  const parts = token.split(".")
  if (parts.length !== 3) throw new UnauthorizedError("Malformed JWT")

  const [headerB64, payloadB64, sigB64] = parts
  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`)

  // Decode before verifying — junk base64/JSON in any segment is malformed.
  // The payload is only TRUSTED after the signature check passes below.
  let sig: Uint8Array<ArrayBuffer>
  let headerKid: string | undefined
  let payload: JWTPayload
  try {
    sig = Uint8Array.from(
      atob(sigB64.replace(/-/g, "+").replace(/_/g, "/")),
      c => c.charCodeAt(0)
    )
    headerKid = (JSON.parse(base64urlDecode(headerB64)) as { kid?: string }).kid
    payload = JSON.parse(base64urlDecode(payloadB64)) as JWTPayload
  } catch {
    throw new UnauthorizedError("Malformed JWT")
  }

  // Pick the key by kid; tokens without a kid (or with an unknown one, e.g.
  // minted before a rotation completed) fall back to trying the whole keyset.
  const keys = await getVerificationKeys()
  const candidates = headerKid
    ? [...keys.filter(k => k.kid === headerKid), ...keys.filter(k => k.kid !== headerKid)]
    : keys

  let valid = false
  for (const { key } of candidates) {
    valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, signingInput)
    if (valid) break
  }

  if (!valid) throw new UnauthorizedError("Invalid JWT signature")

  if (payload.exp < Math.floor(Date.now() / 1000)) {
    throw new SessionExpiredError()
  }

  return payload
}

// ─── JWKS ─────────────────────────────────────────────────────────────────────
// Expose the verification keyset at /api/auth/jwks so third parties can verify
// tokens. During a rotation window both keys appear, each with its kid.

export const getJWKS = async () => {
  const keys = await getVerificationKeys()
  return {
    keys: await Promise.all(
      keys.map(async ({ key, kid }) => {
        const jwk = await crypto.subtle.exportKey("jwk", key)
        return { ...jwk, use: "sig", alg: "RS256", kid }
      })
    ),
  }
}
