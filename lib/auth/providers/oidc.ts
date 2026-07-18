// lib/auth/providers/oidc.ts
// Generic OpenID Connect provider — the universal adapter for corporate and
// self-hosted IdPs (Okta, Auth0, Microsoft Entra, Keycloak, Authentik, …).
// Anything that publishes `{issuer}/.well-known/openid-configuration` works:
//
//   import { oidc } from "@/lib/auth"
//
//   oidc({
//     id: "okta",                            // → /api/auth/oauth/okta
//     issuer: "https://acme.okta.com",
//     clientId: process.env.OKTA_CLIENT_ID!,
//     clientSecret: process.env.OKTA_CLIENT_SECRET!,
//   })
//
// The redirect URI to register with the IdP is
// {NEXT_PUBLIC_APP_URL}/api/auth/callback/{id}.
//
// Don't need this? Delete this file and its export in providers/index.ts —
// nothing else references it.

import { OAuthProfile } from "../types"
import {
  OAuthProvider,
  buildAuthorizationUrl,
  exchangeCode,
  fetchProfile,
} from "./base-oauth"

export type OidcConfig = {
  id: string          // provider id used in routes — lowercase, no spaces
  issuer: string      // e.g. "https://acme.okta.com" (no trailing slash needed)
  clientId: string
  clientSecret: string
  scope?: string[]    // default: openid email profile
}

type DiscoveryDocument = {
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint: string
}

// Standard OIDC userinfo claims (RFC-defined names)
type UserinfoClaims = {
  sub?: string
  email?: string
  email_verified?: boolean
  name?: string
  given_name?: string
  family_name?: string
  picture?: string
  preferred_username?: string
  locale?: string
}

export const oidc = (config: OidcConfig): OAuthProvider => {
  const issuer = config.issuer.replace(/\/$/, "")
  const scope = config.scope ?? ["openid", "email", "profile"]

  // Discovery is fetched once per provider instance and reused. A FAILED
  // fetch is not cached — otherwise one network blip at cold start would
  // wedge the provider until the server restarts.
  let discovery: Promise<DiscoveryDocument> | null = null
  const getDiscovery = (): Promise<DiscoveryDocument> => {
    discovery ??= (async () => {
      const res = await fetch(`${issuer}/.well-known/openid-configuration`)
      if (!res.ok) {
        throw new Error(
          `OIDC discovery failed for ${issuer}: ${res.status} ${res.statusText}`
        )
      }
      const doc = (await res.json()) as Partial<DiscoveryDocument>
      for (const field of ["authorization_endpoint", "token_endpoint", "userinfo_endpoint"] as const) {
        if (!doc[field]) throw new Error(`OIDC discovery for ${issuer} is missing ${field}`)
      }
      return doc as DiscoveryDocument
    })()
    discovery.catch(() => {
      discovery = null // retry on the next request instead of caching the failure
    })
    return discovery
  }

  return {
    name: config.id,

    getAuthorizationUrl: async (redirectUri, state, codeChallenge) => {
      const doc = await getDiscovery()
      return buildAuthorizationUrl(doc.authorization_endpoint, {
        client_id: config.clientId,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: scope.join(" "),
        state,
        // PKCE — compliant servers use it, older ones ignore it harmlessly
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
      })
    },

    exchangeCodeForProfile: async (code, redirectUri, codeVerifier): Promise<OAuthProfile> => {
      const doc = await getDiscovery()

      const tokens = await exchangeCode(doc.token_endpoint, {
        clientId: config.clientId,
        clientSecret: config.clientSecret,
        code,
        redirectUri,
        codeVerifier,
      })

      const claims = (await fetchProfile(
        doc.userinfo_endpoint,
        tokens.access_token
      )) as UserinfoClaims

      if (!claims.sub) throw new Error(`OIDC userinfo from ${issuer} returned no sub`)

      return {
        providerAccountId: claims.sub,
        provider: config.id,
        email: claims.email ?? "",
        emailVerified: claims.email_verified === true,
        name: claims.name ?? null,
        firstName: claims.given_name ?? null,
        lastName: claims.family_name ?? null,
        image: claims.picture ?? null,
        username: claims.preferred_username ?? null,
        locale: claims.locale ?? null,
      }
    },
  }
}
