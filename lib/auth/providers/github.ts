// lib/auth/providers/github.ts

import { GithubProviderConfig, OAuthProfile } from "../types"
import { buildAuthorizationUrl, exchangeCode, fetchProfile, OAuthProvider } from "./base-oauth"

const SCOPES = ["read:user", "user:email"]
const AUTH_URL = "https://github.com/login/oauth/authorize"
const TOKEN_URL = "https://github.com/login/oauth/access_token"
const PROFILE_URL = "https://api.github.com/user"
const EMAILS_URL = "https://api.github.com/user/emails"

type GithubUser = {
  id: number
  email: string | null
  name: string | null
  login: string
  avatar_url: string | null
}

type GithubEmail = { email: string; primary: boolean; verified: boolean }

export const github = (config: Omit<GithubProviderConfig, "provider">): OAuthProvider => ({
  name: "github",

  getAuthorizationUrl: (redirectUri, state, codeChallenge, scope) =>
    buildAuthorizationUrl(AUTH_URL, {
      client_id: config.clientId,
      redirect_uri: redirectUri,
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

    const raw = await fetchProfile(PROFILE_URL, tokens.access_token, {
      "X-GitHub-Api-Version": "2022-11-28",
    }) as GithubUser

    // Always resolve the email via the /user/emails endpoint. The `email` on
    // /user is the *public profile* email and does NOT carry a verification
    // guarantee — trusting it would let an unverified address through. The
    // emails endpoint gives the authoritative `verified` flag (requires the
    // user:email scope, which we request).
    const emails = await fetchProfile(EMAILS_URL, tokens.access_token, {
      "X-GitHub-Api-Version": "2022-11-28",
    }) as unknown as GithubEmail[]

    const chosen =
      emails.find(e => e.primary) ??
      emails.find(e => e.email === raw.email) ??
      null

    const email = chosen?.email ?? raw.email ?? ""
    const emailVerified = chosen?.verified ?? false

    return {
      providerAccountId: String(raw.id),
      provider: "github",
      email,
      emailVerified,
      name: raw.name ?? raw.login ?? null,
      firstName: null,   // GitHub doesn't split names
      lastName: null,
      image: raw.avatar_url ?? null,
      username: raw.login ?? null,
      locale: null,
    }
  },
})
