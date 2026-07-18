// lib/auth/config.ts
// defineConfig — what users call in kavach.config.ts
// Returns a typed config + the auth engine

import { createAuth } from "./auth"
import { KavachConfig } from "./types"
import { OAuthProvider } from "./providers/base-oauth"

export type KavachInstance = ReturnType<typeof createAuth> & {
  config: KavachConfig
  getOAuthProvider: (name: string) => OAuthProvider | undefined
}

export const defineConfig = (config: KavachConfig): KavachInstance => {
  if (!config.adapter) throw new Error("kavach: adapter is required")
  if (!config.providers || config.providers.length === 0) {
    throw new Error("kavach: at least one provider is required")
  }

  const auth = createAuth(config)

  // Build a map of OAuth provider name → OAuthProvider instance
  // Providers are passed as OAuthProvider objects from src/providers/*
  const oauthProviders = new Map<string, OAuthProvider>()
  for (const p of config.providers) {
    if ("getAuthorizationUrl" in p) {
      oauthProviders.set(p.name, p)
    }
  }

  return {
    ...auth,
    config,
    getOAuthProvider: (name: string) => oauthProviders.get(name),
  }
}
