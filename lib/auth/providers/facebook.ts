// lib/auth/providers/facebook.ts

import { FacebookProviderConfig, OAuthProfile } from "../types"
import { buildAuthorizationUrl, exchangeCode, OAuthProvider } from "./base-oauth"

const SCOPES = ["email", "public_profile"]
const AUTH_URL = "https://www.facebook.com/v19.0/dialog/oauth"
const TOKEN_URL = "https://graph.facebook.com/v19.0/oauth/access_token"
const PROFILE_FIELDS = "id,name,first_name,last_name,email,picture.type(large),locale"

export const facebook = (config: Omit<FacebookProviderConfig, "provider">): OAuthProvider => ({
  name: "facebook",

  getAuthorizationUrl: (redirectUri, state, _codeChallenge, scope) =>
    // Facebook supports PKCE but only via its own SDK flow — omit for standard web
    buildAuthorizationUrl(AUTH_URL, {
      client_id: config.clientId,
      redirect_uri: redirectUri,
      scope: [...SCOPES, ...(scope ?? [])].join(","),
      state,
      response_type: "code",
    }),

  exchangeCodeForProfile: async (code, redirectUri, _codeVerifier): Promise<OAuthProfile> => {
    const tokens = await exchangeCode(TOKEN_URL, {
      clientId: config.clientId,
      clientSecret: config.clientSecret,
      code,
      redirectUri,
      codeVerifier: "",  // Facebook doesn't support PKCE in server flow
    })

    // Exchange short-lived token for long-lived one (60 days)
    const longLivedRes = await fetch(
      `https://graph.facebook.com/v19.0/oauth/access_token?grant_type=fb_exchange_token` +
      `&client_id=${config.clientId}&client_secret=${config.clientSecret}` +
      `&fb_exchange_token=${tokens.access_token}`
    )
    const longLivedTokens = await longLivedRes.json()
    const accessToken = longLivedTokens.access_token ?? tokens.access_token

    const profileRes = await fetch(
      `https://graph.facebook.com/v19.0/me?fields=${PROFILE_FIELDS}&access_token=${accessToken}`
    )
    const raw = await profileRes.json()

    return {
      providerAccountId: raw.id,
      provider: "facebook",
      email: raw.email ?? "",
      emailVerified: true,  // Facebook only returns verified emails
      name: raw.name ?? null,
      firstName: raw.first_name ?? null,
      lastName: raw.last_name ?? null,
      image: raw.picture?.data?.url ?? null,
      username: null,
      locale: raw.locale ?? null,
    }
  },
})
