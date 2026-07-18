// lib/auth/providers/apple.ts
// Apple is unique: client_secret is a JWT you sign with your private key (ES256)
// User name/email only comes on the FIRST login — must be persisted immediately

import { AppleProviderConfig, OAuthProfile } from "../types"
import { buildAuthorizationUrl, exchangeCode, OAuthProvider } from "./base-oauth"

const AUTH_URL = "https://appleid.apple.com/auth/authorize"
const TOKEN_URL = "https://appleid.apple.com/auth/token"
const SCOPES = ["name", "email"]

// ─── Apple Client Secret ──────────────────────────────────────────────────────
// Apple requires a JWT signed with ES256 as client_secret, valid max 6 months

const base64url = (input: ArrayBuffer | Uint8Array): string =>
  btoa(String.fromCharCode(...new Uint8Array(input)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "")

const generateAppleClientSecret = async (config: Omit<AppleProviderConfig, "provider">): Promise<string> => {
  const header = base64url(new TextEncoder().encode(JSON.stringify({ alg: "ES256", kid: config.keyId })))

  const now = Math.floor(Date.now() / 1000)
  const payload = base64url(new TextEncoder().encode(JSON.stringify({
    iss: config.teamId,
    iat: now,
    exp: now + 60 * 60 * 24 * 180,  // 180 days max
    aud: "https://appleid.apple.com",
    sub: config.clientId,
  })))

  const pem = config.privateKey
    .replace("-----BEGIN PRIVATE KEY-----", "")
    .replace("-----END PRIVATE KEY-----", "")
    .replace(/\s/g, "")

  const keyData = Uint8Array.from(atob(pem), c => c.charCodeAt(0))
  const key = await crypto.subtle.importKey(
    "pkcs8",
    keyData,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  )

  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(`${header}.${payload}`)
  )

  return `${header}.${payload}.${base64url(sig)}`
}

// ─── Decode ID Token ──────────────────────────────────────────────────────────
// Apple returns user info in the id_token JWT — decode without full verification
// (Apple's JWKS endpoint handles full verification if needed)

type AppleIdTokenClaims = {
  sub: string
  email?: string
  email_verified?: boolean | "true" | "false"
}

const decodeIdToken = (idToken: string): AppleIdTokenClaims => {
  const payload = idToken.split(".")[1]
  return JSON.parse(atob(payload.replace(/-/g, "+").replace(/_/g, "/")))
}

export const apple = (config: Omit<AppleProviderConfig, "provider">): OAuthProvider => ({
  name: "apple",

  getAuthorizationUrl: (redirectUri, state, codeChallenge, scope) =>
    buildAuthorizationUrl(AUTH_URL, {
      client_id: config.clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: [...SCOPES, ...(scope ?? [])].join(" "),
      state,
      response_mode: "form_post",  // Apple requires form_post for name/email
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    }),

  exchangeCodeForProfile: async (code, redirectUri, codeVerifier): Promise<OAuthProfile> => {
    const clientSecret = await generateAppleClientSecret(config)

    const tokens = await exchangeCode(TOKEN_URL, {
      clientId: config.clientId,
      clientSecret,
      code,
      redirectUri,
      codeVerifier,
    })

    if (!tokens.id_token) throw new Error("Apple did not return an id_token")

    const claims = decodeIdToken(tokens.id_token)

    // Apple sends user object only on very first authorization — MUST be stored now
    // It comes as a JSON string in the POST body from Apple's form_post redirect
    // Callers must pass it as extraData if available

    return {
      providerAccountId: claims.sub,
      provider: "apple",
      email: claims.email ?? "",
      emailVerified: claims.email_verified === true || claims.email_verified === "true",
      name: null,         // not in id_token — comes from user object on first login
      firstName: null,    // same
      lastName: null,     // same
      image: null,        // Apple never returns an avatar
      username: null,
      locale: null,
    }
  },
})
