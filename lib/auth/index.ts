// lib/auth/index.ts — main entry point

export { defineConfig } from "./config"

// Providers
export { google, github, facebook, apple, microsoft, linkedin, oidc, password } from "./providers"

// Adapters
// Drizzle is intentionally not re-exported here — importing it from the main
// entry would force drizzle-orm on every consumer. Use the subpath instead:
//   import { createDrizzleAdapter } from "@/lib/auth/adapters/drizzle"
export { createPrismaAdapter } from "./adapters/prisma"

// Rate limiting
export { memoryRateLimiter, databaseRateLimiter, DEFAULT_RULES } from "./rate-limit"

// Types
export type {
  KavachConfig,
  AuthAdapter,
  User,
  Session,
  Password,
  TokenFamily,
  LinkedAccount,
  OAuthProfile,
  ProviderConfig,
  OAuthProviderName,
  CreateUserData,
  CreateSessionData,
  SecurityEvent,
  SecurityEventType,
  CreateSecurityEventData,
  OnSecurityEventFn,
  RateLimiter,
  RateLimitRule,
  RateLimitResult,
  RateLimitAction,
} from "./types"

// Errors
export {
  InvalidCredentialsError,
  SessionExpiredError,
  TokenReplayError,
  OAuthStateError,
  RateLimitError,
  LastAuthMethodError,
  WeakPasswordError,
  UnauthorizedError,
  ForbiddenError,
} from "./errors"
