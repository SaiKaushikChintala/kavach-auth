// lib/auth/providers/google.ts

import { GoogleProviderConfig, OAuthProfile } from "../types"
import { buildAuthorizationUrl, exchangeCode, fetchProfile, OAuthProvider } from "./base-oauth"

const SCOPES = ["openid", "email", "profile"]
const AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
const TOKEN_URL = "https://oauth2.googleapis.com/token"
const PROFILE_URL = "https://www.googleapis.com/oauth2/v3/userinfo"

type GoogleUserInfo = {
  sub: string
  email: string
  email_verified?: boolean
  name?: string
  given_name?: string
  family_name?: string
  picture?: string
  locale?: string
}

export const google = (config: Omit<GoogleProviderConfig, "provider">): OAuthProvider => ({
  name: "google",

  getAuthorizationUrl: (redirectUri, state, codeChallenge, scope) =>
    buildAuthorizationUrl(AUTH_URL, {
      client_id: config.clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: [...SCOPES, ...(scope ?? [])].join(" "),
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
    }),

  exchangeCodeForProfile: async (code, redirectUri, codeVerifier): Promise<OAuthProfile> => {
    const tokens = await exchangeCode(TOKEN_URL, {
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      code,
      redirectUri,
      codeVerifier,
    })

    const raw = await fetchProfile(PROFILE_URL, tokens.access_token) as GoogleUserInfo

    return {
      providerAccountId: raw.sub,
      provider: "google",
      email: raw.email,
      emailVerified: raw.email_verified ?? false,
      name: raw.name ?? null,
      firstName: raw.given_name ?? null,
      lastName: raw.family_name ?? null,
      image: raw.picture ?? null,
      username: null,
      locale: raw.locale ?? null,
    }
  },
})
