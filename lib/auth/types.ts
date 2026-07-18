// lib/auth/types.ts

import type { OAuthProvider } from "./providers/base-oauth"

export * from "./errors"

// ─── Provider Configs ─────────────────────────────────────────────────────────

export type GoogleProviderConfig = {
  provider: "google"
  clientId: string
  clientSecret: string
  scope?: string[]
}

export type GithubProviderConfig = {
  provider: "github"
  clientId: string
  clientSecret: string
  scope?: string[]
}

export type FacebookProviderConfig = {
  provider: "facebook"
  clientId: string
  clientSecret: string
  scope?: string[]
}

export type AppleProviderConfig = {
  provider: "apple"
  clientId: string
  teamId: string
  keyId: string
  privateKey: string  // PEM — used to sign the client secret JWT
  scope?: string[]
}

export type MicrosoftProviderConfig = {
  provider: "microsoft"
  clientId: string
  clientSecret: string
  tenantId?: string   // default "common"
  scope?: string[]
}

export type LinkedInProviderConfig = {
  provider: "linkedin"
  clientId: string
  clientSecret: string
  scope?: string[]
}

export type PasswordProviderConfig = {
  provider: "password"
}

export type OAuthProviderConfig =
  | GoogleProviderConfig
  | GithubProviderConfig
  | FacebookProviderConfig
  | AppleProviderConfig
  | MicrosoftProviderConfig
  | LinkedInProviderConfig

export type ProviderConfig = OAuthProviderConfig | PasswordProviderConfig

// The six built-ins keep autocomplete; `(string & {})` admits custom ids
// from the generic OIDC provider (e.g. "okta", "keycloak").
export type OAuthProviderName = OAuthProviderConfig["provider"] | (string & {})

// ─── Password Auth ────────────────────────────────────────────────────────────

export type PasswordAuthData = {
  email: string
  password: string
}

// ─── OAuth Profile (normalized from each provider) ────────────────────────────

export type OAuthProfile = {
  providerAccountId: string
  provider: OAuthProviderName
  email: string
  emailVerified: boolean
  name: string | null
  firstName: string | null
  lastName: string | null
  image: string | null
  username: string | null
  locale: string | null
}

// ─── User ─────────────────────────────────────────────────────────────────────

export type User = {
  id: string
  email: string
  emailVerified: boolean
  name: string | null
  firstName: string | null
  lastName: string | null
  image: string | null
  username: string | null
  locale: string | null
  createdAt: Date
}

export type CreateUserData = Omit<User, "id" | "createdAt">

// ─── Password ─────────────────────────────────────────────────────────────────

export type Password = {
  id: string
  userId: string
  hash: string
  createdAt: Date
  updatedAt: Date
}

// ─── Token Family ─────────────────────────────────────────────────────────────

export type TokenFamily = {
  id: string
  userId: string
  createdAt: Date
  revokedAt: Date | null
}

// ─── Session ──────────────────────────────────────────────────────────────────

export type Session = {
  id: string
  userId: string
  token: string             // refresh token (raw value, unique)
  tokenFamily: string       // family ID for replay detection
  deviceId: string | null   // persistent per-browser-profile id — one session per device
  userAgent: string | null
  ipAddress: string | null
  location: string | null   // "City, CC" from edge geo headers — display only
  fingerprint: string | null  // SHA-256 of userAgent + ipAddress — compared on every refresh
  rotatedAt: Date | null    // set when this token is rotated; a rotated token
                            // presented again = replay → whole family revoked
  lastUsedAt: Date
  expiresAt: Date
  createdAt: Date
}

export type CreateSessionData = {
  userId: string
  token: string
  tokenFamily: string
  deviceId: string | null
  userAgent: string | null
  ipAddress: string | null
  location: string | null
  fingerprint: string | null
  expiresAt: Date
}

// ─── Linked OAuth Account ─────────────────────────────────────────────────────

export type LinkedAccount = {
  id: string
  userId: string
  provider: OAuthProviderName
  providerAccountId: string
  createdAt: Date
}

// ─── JWT Payload ──────────────────────────────────────────────────────────────

export type JWTPayload = {
  sub: string       // userId
  jti: string       // sessionId
  iat: number
  exp: number
}

// ─── Security Events ──────────────────────────────────────────────────────────
// Audit trail for the moments that matter in an incident investigation.
// Rows cascade with the user (GDPR erasure); `account_deleted` therefore only
// reaches the onSecurityEvent callback, never the table.

export type SecurityEventType =
  | "signin"
  | "signup"
  | "signout"
  | "token_replay"          // a rotated refresh token was reused — theft signal
  | "fingerprint_changed"   // refresh arrived from a new UA/IP fingerprint
  | "password_changed"
  | "password_reset"
  | "session_revoked"
  | "all_sessions_revoked"
  | "provider_linked"
  | "provider_unlinked"
  | "email_change_requested"
  | "email_changed"
  | "account_deleted"

export type SecurityEvent = {
  id: string
  userId: string
  type: SecurityEventType
  ipAddress: string | null
  userAgent: string | null
  metadata: string | null   // JSON string — e.g. {"method":"google"}
  createdAt: Date
}

export type CreateSecurityEventData = Omit<SecurityEvent, "id" | "createdAt">

// Called after each event is stored — wire alerting ("new sign-in — was this
// you?" emails), a queue, or metrics here. Failures are swallowed and logged;
// they never break the auth flow itself.
export type OnSecurityEventFn = (event: CreateSecurityEventData) => void | Promise<void>

// ─── Rate Limiting ────────────────────────────────────────────────────────────
// Pluggable, exactly like the database adapter: pick a limiter in
// kavach.config.ts (memory / database / your own), or omit config.rateLimit
// entirely to disable it. A limiter is one function — given a key and a rule,
// it reports whether this hit is allowed.

export type RateLimitAction = "signin" | "signup" | "email"

export type RateLimitRule = {
  limit: number       // max hits allowed within the window
  windowSec: number   // fixed-window length in seconds
}

export type RateLimitResult = {
  success: boolean    // false once the limit is exceeded
  retryAfter: number  // seconds until the window resets (0 when allowed)
}

export type RateLimiter = (key: string, rule: RateLimitRule) => Promise<RateLimitResult>

// ─── Adapter Interface ────────────────────────────────────────────────────────

export type AuthAdapter = {
  // User
  createUser: (data: CreateUserData) => Promise<User>
  getUserById: (id: string) => Promise<User | null>
  getUserByEmail: (email: string) => Promise<User | null>

  // Password (separate model)
  findPassword: (userId: string) => Promise<Password | null>
  createPassword: (userId: string, hash: string) => Promise<void>
  updatePassword: (userId: string, hash: string) => Promise<void>

  // Session
  createSession: (data: CreateSessionData) => Promise<Session>
  getSession: (token: string) => Promise<Session | null>
  markSessionRotated: (id: string) => Promise<void>
  deleteSession: (token: string) => Promise<void>
  deleteSessionById: (id: string) => Promise<void>
  deleteAllSessions: (userId: string) => Promise<void>
  deleteSessionsByDevice: (userId: string, deviceId: string) => Promise<void>
  getSessionsByUserId: (userId: string) => Promise<Session[]>

  // Token family — refresh token replay detection
  createTokenFamily: (userId: string) => Promise<TokenFamily>
  getTokenFamily: (id: string) => Promise<TokenFamily | null>
  revokeTokenFamily: (id: string) => Promise<void>

  // OAuth accounts
  linkOAuthAccount: (userId: string, provider: OAuthProviderName, providerAccountId: string) => Promise<void>
  unlinkOAuthAccount: (userId: string, provider: OAuthProviderName) => Promise<void>
  getLinkedAccounts: (userId: string) => Promise<LinkedAccount[]>
  getAccountByProvider: (provider: OAuthProviderName, providerAccountId: string) => Promise<LinkedAccount | null>

  // Verification tokens — email verification, password reset, email change
  createVerificationToken: (userId: string, tokenHash: string, type: VerificationTokenType, expiresAt: Date, metadata?: string | null) => Promise<VerificationToken>
  getVerificationToken: (token: string, type: VerificationTokenType) => Promise<VerificationToken | null>
  getLatestVerificationToken: (userId: string, type: VerificationTokenType) => Promise<VerificationToken | null>
  markTokenUsed: (id: string) => Promise<void>
  deleteVerificationTokens: (userId: string, type: VerificationTokenType) => Promise<void>

  // User update — emailVerified flag, profile fields, email change
  updateUser: (id: string, data: Partial<Pick<User, "email" | "emailVerified" | "name" | "image">>) => Promise<User>
  deleteUser: (id: string) => Promise<void>

  // Security events — persisted audit trail
  createSecurityEvent: (data: CreateSecurityEventData) => Promise<void>
  getSecurityEvents: (userId: string, limit?: number) => Promise<SecurityEvent[]>

  // Rate limiting — atomic fixed-window counter. Optional: only needed by the
  // database rate limiter; the Prisma and Drizzle adapters implement it.
  incrementRateLimit?: (key: string, windowSec: number) => Promise<{ count: number; resetAt: Date }>

  // Maintenance — prune expired/used rows; wire to a daily cron
  cleanupExpired: () => Promise<{ sessions: number; verificationTokens: number; tokenFamilies: number; rateLimits: number }>
}

// ─── Verification Token ───────────────────────────────────────────────────────

export type VerificationTokenType = "email_verification" | "password_reset" | "email_change"

export type VerificationToken = {
  id: string
  userId: string
  token: string                   // random — stored as SHA-256 hash in DB
  type: VerificationTokenType
  metadata: string | null         // JSON payload — e.g. {"newEmail":"..."} for email_change
  expiresAt: Date
  usedAt: Date | null
  lastSentAt: Date                // when last sent — cooldown starts from here
  createdAt: Date
}

// ─── Email Callbacks ──────────────────────────────────────────────────────────
// kavach never sends email directly — callers provide these functions
// plug in Resend, Nodemailer, SES, Postmark — whatever you use

export type SendVerificationEmailFn = (params: {
  to: string
  url: string               // the full verification URL to put in the email
  token: string             // raw token if you want to build your own URL
}) => Promise<void>

export type SendPasswordResetEmailFn = (params: {
  to: string
  url: string
  token: string
}) => Promise<void>

// Sent to the NEW address — clicking the link commits the change
export type SendEmailChangeFn = (params: {
  to: string          // the new address
  url: string
  token: string
  newEmail: string
}) => Promise<void>

// Security notice sent to the OLD address when a change is requested
export type SendEmailChangeNoticeFn = (params: {
  to: string          // the old address
  newEmail: string
}) => Promise<void>

// ─── Kavach Config ────────────────────────────────────────────────────────────

export type KavachConfig = {
  adapter: AuthAdapter
  // Password config object or OAuth provider instances from src/providers/*
  providers: (ProviderConfig | OAuthProvider)[]
  // Your app's public URL — used to build email links (verification, reset)
  // e.g. "https://myapp.com" — falls back to NEXT_PUBLIC_APP_URL if not set
  baseUrl?: string
  session?: {
    maxAge?: number       // seconds — default 30 days
    maxSessions?: number  // default 5
  }
  pages?: {
    signIn?: string
    signUp?: string
    afterSignIn?: string
    afterSignOut?: string
    account?: string   // where the "Connect account" flow returns to — default /account
  }
  // Origins allowed to make mutating requests — Origin/Referer header must match one
  // e.g. ["https://myapp.com"] — defaults to [baseUrl] if not set
  allowedOrigins?: string[]
  // email callbacks — required if you enable password reset / email verification
  email?: {
    sendVerification?: SendVerificationEmailFn
    sendPasswordReset?: SendPasswordResetEmailFn
    sendEmailChange?: SendEmailChangeFn
    sendEmailChangeNotice?: SendEmailChangeNoticeFn
  }
  // event hooks — onSecurityEvent fires for every event; the named callbacks
  // are sugar for the common lifecycle moments (welcome email, CRM row,
  // Slack ping) so app code doesn't need to switch on event.type
  events?: {
    onSecurityEvent?: OnSecurityEventFn
    onUserCreated?: OnSecurityEventFn     // fires on "signup"
    onSignIn?: OnSecurityEventFn          // fires on "signin"
    onSignOut?: OnSecurityEventFn         // fires on "signout"
    onAccountDeleted?: OnSecurityEventFn  // fires on "account_deleted"
  }
  // rate limiting — omit to disable. Pick a limiter (memory / database / your
  // own) and optionally override the per-action defaults.
  rateLimit?: {
    limiter: RateLimiter
    rules?: Partial<Record<RateLimitAction, RateLimitRule>>
  }
}
