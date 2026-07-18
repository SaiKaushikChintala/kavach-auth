// lib/auth/providers/microsoft.ts

import { MicrosoftProviderConfig, OAuthProfile } from "../types"
import { buildAuthorizationUrl, exchangeCode, fetchProfile, OAuthProvider } from "./base-oauth"

const SCOPES = ["openid", "email", "profile", "User.Read"]
const PROFILE_URL = "https://graph.microsoft.com/v1.0/me"

type MicrosoftUser = {
  id: string
  mail: string | null
  userPrincipalName: string
  displayName: string | null
  givenName: string | null
  surname: string | null
  preferredLanguage: string | null
}

export const microsoft = (config: Omit<MicrosoftProviderConfig, "provider">): OAuthProvider => {
  const tenantId = config.tenantId ?? "common"
  const AUTH_URL = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/authorize`
  const TOKEN_URL = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`

  return {
    name: "microsoft",

    getAuthorizationUrl: (redirectUri, state, codeChallenge, scope) =>
      buildAuthorizationUrl(AUTH_URL, {
        client_id: config.clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: [...SCOPES, ...(scope ?? [])].join(" "),
        state,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        prompt: "select_account",
      }),

    exchangeCodeForProfile: async (code, redirectUri, codeVerifier): Promise<OAuthProfile> => {
      const tokens = await exchangeCode(TOKEN_URL, {
        clientId: config.clientId,
        clientSecret: config.clientSecret,
        code,
        redirectUri,
        codeVerifier,
      })

      const raw = await fetchProfile(PROFILE_URL, tokens.access_token) as MicrosoftUser

      // Microsoft photo requires a separate call — skip for now
      // GET /me/photo/$value with the same token

      return {
        providerAccountId: raw.id,
        provider: "microsoft",
        email: raw.mail ?? raw.userPrincipalName ?? "",
        emailVerified: true,  // Microsoft accounts are always verified
        name: raw.displayName ?? null,
        firstName: raw.givenName ?? null,
        lastName: raw.surname ?? null,
        image: null,
        username: null,
        locale: raw.preferredLanguage ?? null,
      }
    },
  }
}
