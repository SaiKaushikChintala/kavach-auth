// lib/auth/providers/linkedin.ts
// Uses LinkedIn OpenID Connect (v2 userinfo endpoint)

import { LinkedInProviderConfig, OAuthProfile } from "../types"
import { buildAuthorizationUrl, exchangeCode, fetchProfile, OAuthProvider } from "./base-oauth"

const SCOPES = ["openid", "profile", "email"]
const AUTH_URL = "https://www.linkedin.com/oauth/v2/authorization"
const TOKEN_URL = "https://www.linkedin.com/oauth/v2/accessToken"
const PROFILE_URL = "https://api.linkedin.com/v2/userinfo"

type LinkedInUserInfo = {
  sub: string
  email?: string
  email_verified?: boolean
  name?: string
  given_name?: string
  family_name?: string
  picture?: string
  locale?: { language: string; country: string }
}

export const linkedin = (config: Omit<LinkedInProviderConfig, "provider">): OAuthProvider => ({
  name: "linkedin",

  getAuthorizationUrl: (redirectUri, state, _codeChallenge, scope) =>
    // LinkedIn OIDC doesn't support PKCE yet — omit code_challenge
    buildAuthorizationUrl(AUTH_URL, {
      client_id: config.clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: [...SCOPES, ...(scope ?? [])].join(" "),
      state,
    }),

  exchangeCodeForProfile: async (code, redirectUri, _codeVerifier): Promise<OAuthProfile> => {
    const tokens = await exchangeCode(TOKEN_URL, {
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      code,
      redirectUri,
      codeVerifier: "",  // not supported
    })

    const raw = await fetchProfile(PROFILE_URL, tokens.access_token) as LinkedInUserInfo

    return {
      providerAccountId: raw.sub,
      provider: "linkedin",
      email: raw.email ?? "",
      emailVerified: raw.email_verified ?? false,
      name: raw.name ?? null,
      firstName: raw.given_name ?? null,
      lastName: raw.family_name ?? null,
      image: raw.picture ?? null,
      username: null,
      locale: raw.locale ? `${raw.locale.language}_${raw.locale.country}` : null,
    }
  },
})
