// lib/auth/providers/base-oauth.ts
// Shared OAuth 2.0 logic — providers call into this

import { OAuthProfile, OAuthProviderName } from "../types"

export type TokenResponse = {
  access_token: string
  token_type: string
  id_token?: string
  refresh_token?: string
  expires_in?: number
  scope?: string
}

// ─── Code Exchange ────────────────────────────────────────────────────────────

export const exchangeCode = async (
  tokenEndpoint: string,
  params: {
    clientId: string
    clientSecret: string
    code: string
    redirectUri: string
    codeVerifier: string
    extraParams?: Record<string, string>
  }
): Promise<TokenResponse> => {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: params.clientId,
    client_secret: params.clientSecret,
    code: params.code,
    redirect_uri: params.redirectUri,
    code_verifier: params.codeVerifier,
    ...params.extraParams,
  })

  const res = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: body.toString(),
  })

  if (!res.ok) {
    const err = await res.text()
    throw new Error(`Token exchange failed: ${err}`)
  }

  return res.json()
}

// ─── Fetch Profile ────────────────────────────────────────────────────────────

export const fetchProfile = async (
  url: string,
  accessToken: string,
  extraHeaders?: Record<string, string>
): Promise<Record<string, unknown>> => {
  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
      ...extraHeaders,
    },
  })

  if (!res.ok) throw new Error(`Profile fetch failed: ${res.statusText}`)
  return res.json()
}

// ─── Authorization URL ────────────────────────────────────────────────────────

export const buildAuthorizationUrl = (
  baseUrl: string,
  params: Record<string, string>
): string => {
  const url = new URL(baseUrl)
  Object.entries(params).forEach(([k, v]) => url.searchParams.set(k, v))
  return url.toString()
}

// ─── Provider Interface ───────────────────────────────────────────────────────

export type OAuthProvider = {
  name: OAuthProviderName
  // May return a Promise — the generic OIDC provider resolves its endpoints
  // from the issuer's discovery document on first use
  getAuthorizationUrl: (
    redirectUri: string,
    state: string,
    codeChallenge: string,
    scope?: string[]
  ) => string | Promise<string>
  exchangeCodeForProfile: (
    code: string,
    redirectUri: string,
    codeVerifier: string
  ) => Promise<OAuthProfile>
}
