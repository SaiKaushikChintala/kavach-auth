// lib/auth/providers/index.ts

export { google } from "./google"
export { github } from "./github"
export { facebook } from "./facebook"
export { apple } from "./apple"
export { microsoft } from "./microsoft"
export { linkedin } from "./linkedin"

// Generic OpenID Connect — any issuer with a discovery document
// (Okta, Auth0, Keycloak, Entra, …). Safe to delete if unused.
export { oidc } from "./oidc"
export type { OidcConfig } from "./oidc"

// Password provider is a config marker — no OAuth logic
export const password = () => ({ provider: "password" as const })

export type { OAuthProvider, TokenResponse } from "./base-oauth"
