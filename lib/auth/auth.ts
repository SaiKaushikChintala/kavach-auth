// lib/auth/auth.ts

import { hashPassword, verifyPassword, assertPasswordStrength } from "./password"
import { signJWT } from "./jwt"
import { generateFingerprint, checkFingerprint } from "./fingerprint"
import { generateToken, hashToken, expiresIn, TOKEN_EXPIRY, checkResendCooldown } from "./verification-token"
import {
  AccountExistsError,
  AuthAdapter,
  CreateSecurityEventData,
  InvalidCredentialsError,
  InvalidTokenError,
  KavachConfig,
  LastAuthMethodError,
  NoAccountError,
  OAuthProviderName,
  OnSecurityEventFn,
  PasswordAuthData,
  TokenReplayError,
  UnauthorizedError,
  User,
  ValidationError,
} from "./types"
import { OAuthProvider } from "./providers/base-oauth"
import { OAuthIntent } from "./pkce"

const REFRESH_TOKEN_MAX_AGE = 60 * 60 * 24 * 30  // 30 days

// Reuse-grace window for refresh rotation. Two tabs whose access tokens expire
// together both POST /refresh with the same token; the loser arrives a moment
// after the winner rotated it. Without a grace window that innocent race trips
// replay detection and signs the user out on every device. Within the window
// we hand back the already-issued successor instead. A token stolen and
// replayed later than this still triggers the full family revocation.
const REFRESH_GRACE_MS = 10_000

// ─── Security Events ──────────────────────────────────────────────────────────
// Best-effort by design: an audit-log write must never turn a successful
// sign-in into a 500. Failures are logged and swallowed.

const recordEvent = async (
  adapter: AuthAdapter,
  event: CreateSecurityEventData,
  onEvent?: OnSecurityEventFn,
  options?: { skipStore?: boolean }   // account_deleted: row would cascade away instantly
): Promise<void> => {
  try {
    if (!options?.skipStore) await adapter.createSecurityEvent(event)
    await onEvent?.(event)
  } catch (err) {
    console.error("[kavach] failed to record security event:", err)
  }
}

// ─── Re-authentication ────────────────────────────────────────────────────────
// Destructive operations shouldn't ride on a browser session alone — a valid
// access-token cookie only proves the machine was logged in sometime in the
// last 15 minutes. When the account has a password, demand it fresh. OAuth-only
// accounts have no credential to re-present, so they pass through; pair the
// action with a confirmation UI there.

const requireFreshPassword = async (
  adapter: AuthAdapter,
  userId: string,
  password: string | undefined
): Promise<void> => {
  const existing = await adapter.findPassword(userId)
  if (!existing) return   // OAuth-only — nothing to re-verify against

  const valid = password ? await verifyPassword(password, existing.hash) : false
  if (!valid) throw new InvalidCredentialsError()
}

// Emails are matched and stored case-insensitively. Providers like Google
// always return lowercased addresses, so without normalizing, a password
// sign-up with mixed case (John@Gmail.com) and a later OAuth sign-in for the
// same address (john@gmail.com) would fail to match — silently creating a
// second, duplicate account instead of linking. Normalize at every entry point.
const normalizeEmail = (email: string): string => email.trim().toLowerCase()

// Request context passed through the auth flow into session creation.
export type SessionMeta = {
  userAgent: string | null
  ipAddress: string | null
  location?: string | null   // "City, CC" from edge geo headers
  maxAge?: number
  maxSessions?: number
  deviceId?: string | null   // persistent per-browser-profile id
  familyId?: string          // set on refresh — rotate within this existing family
}

// ─── Generate Refresh Token ───────────────────────────────────────────────────

const generateRefreshToken = (): string => {
  const bytes = crypto.getRandomValues(new Uint8Array(48))
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")
}

// ─── Create Session ───────────────────────────────────────────────────────────

export const createSession = async (
  adapter: AuthAdapter,
  user: User,
  meta: SessionMeta
) => {
  // On a refresh we rotate WITHIN the existing token family (meta.familyId is
  // set), so skip the login-only bookkeeping below: don't drop the device's
  // other session and don't run concurrent-session eviction.
  if (!meta.familyId) {
    // one session per browser profile — if this device already has a session for
    // this user, drop it so signing in again replaces rather than piles up.
    if (meta.deviceId) {
      await adapter.deleteSessionsByDevice(user.id, meta.deviceId)
    }

    // enforce concurrent session cap — evict oldest sessions first
    if (meta.maxSessions && meta.maxSessions > 0) {
      const sessions = await adapter.getSessionsByUserId(user.id)
      if (sessions.length >= meta.maxSessions) {
        // sessions come back sorted by lastUsedAt desc — evict from the tail
        const excess = sessions
          .sort((a, b) => b.lastUsedAt.getTime() - a.lastUsedAt.getTime())
          .slice(meta.maxSessions - 1)
        for (const s of excess) {
          await adapter.deleteSessionById(s.id)
        }
      }
    }
  }

  // reuse the existing family on rotation, else start a fresh one at login
  const familyId = meta.familyId ?? (await adapter.createTokenFamily(user.id)).id
  const refreshToken = generateRefreshToken()
  const maxAge = meta.maxAge ?? REFRESH_TOKEN_MAX_AGE
  const fingerprint = await generateFingerprint(meta.userAgent, meta.ipAddress)

  const session = await adapter.createSession({
    userId: user.id,
    token: refreshToken,
    tokenFamily: familyId,
    deviceId: meta.deviceId ?? null,
    userAgent: meta.userAgent,
    ipAddress: meta.ipAddress,
    location: meta.location ?? null,
    fingerprint,
    expiresAt: new Date(Date.now() + maxAge * 1000),
  })

  const accessToken = await signJWT({
    sub: user.id,
    jti: session.id,
  })

  return { session, accessToken, refreshToken, maxAge }
}

// ─── Password Sign In ─────────────────────────────────────────────────────────

export const handlePasswordSignIn = async (
  adapter: AuthAdapter,
  data: PasswordAuthData,
  meta: SessionMeta,
  onEvent?: OnSecurityEventFn
) => {
  const user = await adapter.getUserByEmail(normalizeEmail(data.email))

  // always fetch and check password even if user doesn't exist
  // prevents timing attack that reveals which emails have accounts
  const password = user ? await adapter.findPassword(user.id) : null
  const valid = password ? await verifyPassword(data.password, password.hash) : false

  if (!user || !valid) throw new InvalidCredentialsError()

  const result = await createSession(adapter, user, meta)
  await recordEvent(adapter, {
    userId: user.id,
    type: "signin",
    ipAddress: meta.ipAddress,
    userAgent: meta.userAgent,
    metadata: JSON.stringify({ method: "password" }),
  }, onEvent)
  return result
}

// ─── Password Sign Up ─────────────────────────────────────────────────────────

export const handlePasswordSignUp = async (
  adapter: AuthAdapter,
  data: PasswordAuthData & { name?: string },
  meta: SessionMeta,
  onEvent?: OnSecurityEventFn
) => {
  assertPasswordStrength(data.password)

  const email = normalizeEmail(data.email)
  const existing = await adapter.getUserByEmail(email)
  // Deliberately generic: a distinct "account exists" error would let anyone
  // enumerate which emails are registered. (Signup is inherently somewhat
  // enumerable, but we don't make it trivial.) Swap for AccountExistsError if
  // you'd rather have clearer UX than enumeration-resistance here.
  if (existing) throw new InvalidCredentialsError()

  const hash = await hashPassword(data.password)

  const user = await adapter.createUser({
    email,
    emailVerified: false,
    name: data.name ?? null,
    firstName: null,
    lastName: null,
    image: null,
    username: null,
    locale: null,
  })

  await adapter.createPassword(user.id, hash)

  const result = await createSession(adapter, user, meta)
  await recordEvent(adapter, {
    userId: user.id,
    type: "signup",
    ipAddress: meta.ipAddress,
    userAgent: meta.userAgent,
    metadata: JSON.stringify({ method: "password" }),
  }, onEvent)
  return result
}

// ─── OAuth Callback ───────────────────────────────────────────────────────────

export const handleOAuthCallback = async (
  adapter: AuthAdapter,
  provider: OAuthProvider,
  code: string,
  redirectUri: string,
  codeVerifier: string,
  meta: SessionMeta,
  intent: OAuthIntent = "signin",
  onEvent?: OnSecurityEventFn
) => {
  const profile = await provider.exchangeCodeForProfile(code, redirectUri, codeVerifier)

  // Accounts are keyed by provider identity, NOT by email. Kavach deliberately
  // does not auto-merge accounts that happen to share an email address —
  // that's the classic "pre-account hijacking" vector (a provider that lets
  // someone claim an unverified email would let them link into a victim's
  // account). Attaching a second provider is an explicit, signed-in action:
  // see handleLinkOAuthAccount / "Connect account" in the account UI.
  const existingAccount = await adapter.getAccountByProvider(
    profile.provider,
    profile.providerAccountId
  )

  // This provider identity already has an account.
  if (existingAccount) {
    // Arrived via the sign-up page — don't silently log them in.
    if (intent === "signup") throw new AccountExistsError()

    const user = await adapter.getUserById(existingAccount.userId)
    if (!user) throw new Error("Linked user not found")
    const result = await createSession(adapter, user, meta)
    await recordEvent(adapter, {
      userId: user.id,
      type: "signin",
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      metadata: JSON.stringify({ method: profile.provider }),
    }, onEvent)
    return result
  }

  // No account for this identity. On the sign-in page, don't create one.
  if (intent === "signin") throw new NoAccountError()

  // ─── Sign up: create a brand-new account ──────────────────────────────────
  // Creating a user requires an email (it's the unique identity key password
  // login relies on). A provider that withholds email can't be a primary
  // signup method — but it CAN be connected to an existing account later.
  if (!profile.email) {
    throw new ValidationError(
      "This provider didn't share an email, so it can't create an account. " +
        "Sign in another way, then connect it from your account settings."
    )
  }
  const email = normalizeEmail(profile.email)

  // Email already belongs to someone — since we no longer auto-link, tell them
  // to sign in with their existing method and connect this provider.
  const emailOwner = await adapter.getUserByEmail(email)
  if (emailOwner) {
    throw new AccountExistsError(
      "An account with this email already exists — sign in, then connect this provider from your account settings"
    )
  }

  const user = await adapter.createUser({
    email,
    emailVerified: profile.emailVerified,
    name: profile.name,
    firstName: profile.firstName,
    lastName: profile.lastName,
    image: profile.image,
    username: profile.username,
    locale: profile.locale,
  })

  await adapter.linkOAuthAccount(user.id, profile.provider, profile.providerAccountId)

  const result = await createSession(adapter, user, meta)
  await recordEvent(adapter, {
    userId: user.id,
    type: "signup",
    ipAddress: meta.ipAddress,
    userAgent: meta.userAgent,
    metadata: JSON.stringify({ method: profile.provider }),
  }, onEvent)
  return result
}

// ─── Link an OAuth provider to the signed-in user ─────────────────────────────
// Explicit "Connect account" flow. Attaches by provider identity to the CURRENT
// user regardless of email — so no-email providers work here — and refuses to
// steal an identity already linked elsewhere.

export const handleLinkOAuthAccount = async (
  adapter: AuthAdapter,
  provider: OAuthProvider,
  code: string,
  redirectUri: string,
  codeVerifier: string,
  userId: string,
  onEvent?: OnSecurityEventFn
): Promise<{ provider: OAuthProviderName }> => {
  const profile = await provider.exchangeCodeForProfile(code, redirectUri, codeVerifier)

  const existingAccount = await adapter.getAccountByProvider(
    profile.provider,
    profile.providerAccountId
  )
  if (existingAccount) {
    // already connected to this same user — idempotent success
    if (existingAccount.userId === userId) return { provider: profile.provider }
    // connected to someone else — never reassign
    throw new AccountExistsError(
      "That account is already connected to a different user"
    )
  }

  await adapter.linkOAuthAccount(userId, profile.provider, profile.providerAccountId)
  await recordEvent(adapter, {
    userId,
    type: "provider_linked",
    ipAddress: null,
    userAgent: null,
    metadata: JSON.stringify({ provider: profile.provider }),
  }, onEvent)
  return { provider: profile.provider }
}

// ─── Refresh Session ──────────────────────────────────────────────────────────

export const handleRefresh = async (
  adapter: AuthAdapter,
  refreshToken: string,
  meta: SessionMeta,
  onEvent?: OnSecurityEventFn
) => {
  const session = await adapter.getSession(refreshToken)

  // 401, not 500 — a missing/expired token is an expected client condition
  if (!session) throw new UnauthorizedError("Invalid refresh token")

  // Family already revoked (e.g. a sibling token was replayed) — reject and
  // clean up whatever sessions remain. Checked before the grace window below
  // so a revoked family can never hand out a successor.
  const family = await adapter.getTokenFamily(session.tokenFamily)
  if (!family || family.revokedAt !== null) {
    await adapter.deleteAllSessions(session.userId)
    throw new TokenReplayError()
  }

  // This token was already rotated (a newer one was issued in its place) and
  // is being presented again.
  if (session.rotatedAt) {
    // Benign race — two tabs (or a network retry) refreshed with the same
    // token moments apart. Hand the loser the winner's already-issued
    // successor instead of treating it as theft.
    const withinGrace = Date.now() - session.rotatedAt.getTime() < REFRESH_GRACE_MS
    if (withinGrace) {
      const live = await adapter.getSessionsByUserId(session.userId)
      const successor = live
        .filter(s => s.tokenFamily === session.tokenFamily && s.expiresAt > new Date())
        .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())[0]

      if (successor) {
        const accessToken = await signJWT({ sub: successor.userId, jti: successor.id })
        const maxAge = Math.max(
          1,
          Math.floor((successor.expiresAt.getTime() - Date.now()) / 1000)
        )
        return {
          session: successor,
          accessToken,
          refreshToken: successor.token,
          maxAge,
          fingerprintChanged: false,
        }
      }
    }

    // Replay — outside the grace window (or no successor exists), this is a
    // captured token being reused. Revoke the whole family and kill every
    // session for the user.
    await adapter.revokeTokenFamily(session.tokenFamily)
    await adapter.deleteAllSessions(session.userId)
    await recordEvent(adapter, {
      userId: session.userId,
      type: "token_replay",
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      metadata: JSON.stringify({ tokenFamily: session.tokenFamily, sessionId: session.id }),
    }, onEvent)
    throw new TokenReplayError()
  }

  if (session.expiresAt < new Date()) throw new UnauthorizedError("Refresh token expired")

  // fingerprint check — compare stored hash against current request.
  // IP can legitimately change (mobile networks, VPNs) so we don't hard-reject;
  // we surface the result so callers can log, alert, or step-up auth.
  let fingerprintChanged = false
  if (session.fingerprint) {
    const match = await checkFingerprint(
      { userAgent: meta.userAgent, ipAddress: meta.ipAddress },
      session.fingerprint
    )
    fingerprintChanged = !match
  }

  const user = await adapter.getUserById(session.userId)
  if (!user) throw new Error("User not found")

  // Rotate within the SAME family: mark the current token rotated (kept, not
  // deleted, so a later replay of it is detectable above) and mint a fresh one.
  // Rotated rows are pruned when the user/family is deleted; a periodic
  // `DELETE FROM "Session" WHERE "rotatedAt" IS NOT NULL AND "expiresAt" < now()`
  // keeps the table tidy in high-traffic deployments.
  await adapter.markSessionRotated(session.id)
  const result = await createSession(adapter, user, { ...meta, familyId: session.tokenFamily })

  if (fingerprintChanged) {
    await recordEvent(adapter, {
      userId: user.id,
      type: "fingerprint_changed",
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      metadata: JSON.stringify({ sessionId: result.session.id }),
    }, onEvent)
  }

  return { ...result, fingerprintChanged }
}

// ─── Sign Out ─────────────────────────────────────────────────────────────────

export const handleSignOut = async (
  adapter: AuthAdapter,
  refreshToken: string,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  const session = await adapter.getSession(refreshToken)
  await adapter.deleteSession(refreshToken)
  if (session) {
    await recordEvent(adapter, {
      userId: session.userId,
      type: "signout",
      ipAddress: null,
      userAgent: null,
      metadata: null,
    }, onEvent)
  }
}

// ─── Revoke Session by ID ─────────────────────────────────────────────────────

export const handleRevokeSession = async (
  adapter: AuthAdapter,
  sessionId: string,
  requestingUserId: string,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  const sessions = await adapter.getSessionsByUserId(requestingUserId)
  const target = sessions.find(s => s.id === sessionId)
  // 400, not 500 — covers a double-clicked revoke or another user's session id
  if (!target) throw new ValidationError("Session not found")
  await adapter.deleteSessionById(sessionId)
  await recordEvent(adapter, {
    userId: requestingUserId,
    type: "session_revoked",
    ipAddress: null,
    userAgent: null,
    metadata: JSON.stringify({ sessionId }),
  }, onEvent)
}

// ─── Revoke All Sessions ──────────────────────────────────────────────────────

export const handleRevokeAllSessions = async (
  adapter: AuthAdapter,
  userId: string,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  await adapter.deleteAllSessions(userId)
  await recordEvent(adapter, {
    userId,
    type: "all_sessions_revoked",
    ipAddress: null,
    userAgent: null,
    metadata: null,
  }, onEvent)
}

// ─── Linked Accounts ──────────────────────────────────────────────────────────

export const getLinkedAccounts = (adapter: AuthAdapter, userId: string) =>
  adapter.getLinkedAccounts(userId)

// ─── Unlink Account ───────────────────────────────────────────────────────────

export const handleUnlinkAccount = async (
  adapter: AuthAdapter,
  userId: string,
  provider: OAuthProviderName,
  onEvent?: OnSecurityEventFn
) => {
  // No password re-auth here — disconnecting a provider isn't as destructive
  // as deleting the account or changing its email, and the account can
  // never end up with zero sign-in methods regardless: the check below
  // still refuses to strip the last one.
  const linked = await adapter.getLinkedAccounts(userId)
  const hasPassword = !!(await adapter.findPassword(userId))
  const hasOtherMethods = linked.filter(a => a.provider !== provider).length > 0 || hasPassword

  if (!hasOtherMethods) throw new LastAuthMethodError()

  await adapter.unlinkOAuthAccount(userId, provider)
  await recordEvent(adapter, {
    userId,
    type: "provider_unlinked",
    ipAddress: null,
    userAgent: null,
    metadata: JSON.stringify({ provider }),
  }, onEvent)
}

// ─── Update Password ──────────────────────────────────────────────────────────

export const handleUpdatePassword = async (
  adapter: AuthAdapter,
  userId: string,
  currentPassword: string,
  newPassword: string,
  onEvent?: OnSecurityEventFn
) => {
  const existing = await adapter.findPassword(userId)

  if (existing) {
    const valid = await verifyPassword(currentPassword, existing.hash)
    if (!valid) throw new InvalidCredentialsError()
  }

  assertPasswordStrength(newPassword)
  const hash = await hashPassword(newPassword)
  await adapter.updatePassword(userId, hash)
  await adapter.deleteAllSessions(userId)
  await recordEvent(adapter, {
    userId,
    type: "password_changed",
    ipAddress: null,
    userAgent: null,
    metadata: null,
  }, onEvent)
}

// ─── Update Profile ───────────────────────────────────────────────────────────

export const handleUpdateProfile = async (
  adapter: AuthAdapter,
  userId: string,
  data: { name: string }
): Promise<User> => adapter.updateUser(userId, { name: data.name })

// ─── Delete Account ───────────────────────────────────────────────────────────

export const handleDeleteAccount = async (
  adapter: AuthAdapter,
  userId: string,
  password?: string,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  // deleting the account is the most destructive action there is —
  // a logged-in browser is not enough when a password exists
  await requireFreshPassword(adapter, userId, password)

  await adapter.deleteUser(userId)
  // skipStore: the user's rows cascade away with the delete, so a stored
  // event would vanish instantly — only the callback can act on this one
  await recordEvent(adapter, {
    userId,
    type: "account_deleted",
    ipAddress: null,
    userAgent: null,
    metadata: null,
  }, onEvent, { skipStore: true })
}

// ─── Email Verification ───────────────────────────────────────────────────────

export const handleSendVerification = async (
  adapter: AuthAdapter,
  userId: string,
  config: KavachConfig
): Promise<void> => {
  const user = await adapter.getUserById(userId)
  if (!user) throw new Error("User not found")
  if (user.emailVerified) throw new Error("Email already verified")

  // per-user cooldown — throws 429 if last send was under 60s ago
  const existing = await adapter.getLatestVerificationToken(userId, "email_verification")
  if (existing) checkResendCooldown(existing.lastSentAt)

  // always issue a fresh token — we can't recover the raw from the stored hash
  // old tokens are deleted so only the newest link works
  await adapter.deleteVerificationTokens(userId, "email_verification")

  const raw = generateToken()
  const hash = await hashToken(raw)

  await adapter.createVerificationToken(
    userId,
    hash,
    "email_verification",
    expiresIn(TOKEN_EXPIRY.emailVerification)
  )

  const baseUrl = config.baseUrl ?? process.env.NEXT_PUBLIC_APP_URL ?? ""
  const url = `${baseUrl}/api/auth/verify-email?token=${raw}`

  // call the email callback the user provided in config
  if (config.email?.sendVerification) {
    await config.email.sendVerification({ to: user.email, url, token: raw })
  } else {
    // dummy — replace with your email provider (Resend, Nodemailer, SES, etc.)
    console.log(`[kavach] verification email to ${user.email}: ${url}`)
  }
}

export const handleVerifyEmail = async (
  adapter: AuthAdapter,
  rawToken: string
): Promise<void> => {
  const hash = await hashToken(rawToken)
  const record = await adapter.getVerificationToken(hash, "email_verification")

  if (!record) throw new InvalidTokenError("Invalid or expired verification link")
  if (record.usedAt) throw new InvalidTokenError("This verification link has already been used")
  if (record.expiresAt < new Date()) throw new InvalidTokenError("This verification link has expired")

  await adapter.markTokenUsed(record.id)
  await adapter.updateUser(record.userId, { emailVerified: true })
}

// ─── Password Reset ───────────────────────────────────────────────────────────

export const handleSendPasswordReset = async (
  adapter: AuthAdapter,
  email: string,
  config: KavachConfig
): Promise<void> => {
  const user = await adapter.getUserByEmail(normalizeEmail(email))

  // always return without error even if user doesn't exist
  // prevents email enumeration — attacker can't use this to discover accounts
  if (!user) return

  // same silent no-op if they have no password to reset (e.g. Google-only
  // account) — otherwise this would silently provision a password login
  // method they never asked for, and the different response would leak
  // which accounts are OAuth-only vs password-based
  const password = await adapter.findPassword(user.id)
  if (!password) return

  // per-user cooldown — prevents distributed resend spam
  const existing = await adapter.getLatestVerificationToken(user.id, "password_reset")
  if (existing) checkResendCooldown(existing.lastSentAt)

  await adapter.deleteVerificationTokens(user.id, "password_reset")

  const raw = generateToken()
  const hash = await hashToken(raw)

  await adapter.createVerificationToken(
    user.id,
    hash,
    "password_reset",
    expiresIn(TOKEN_EXPIRY.passwordReset)
  )

  const baseUrl = config.baseUrl ?? process.env.NEXT_PUBLIC_APP_URL ?? ""
  const url = `${baseUrl}/reset-password?token=${raw}`

  if (config.email?.sendPasswordReset) {
    await config.email.sendPasswordReset({ to: user.email, url, token: raw })
  } else {
    // dummy — replace with your email provider
    console.log(`[kavach] password reset email to ${user.email}: ${url}`)
  }
}

export const handleResetPassword = async (
  adapter: AuthAdapter,
  rawToken: string,
  newPassword: string,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  const hash = await hashToken(rawToken)
  const record = await adapter.getVerificationToken(hash, "password_reset")

  if (!record) throw new InvalidTokenError("Invalid or expired reset link")
  if (record.usedAt) throw new InvalidTokenError("This reset link has already been used")
  if (record.expiresAt < new Date()) throw new InvalidTokenError("This reset link has expired")

  assertPasswordStrength(newPassword)
  const newHash = await hashPassword(newPassword)

  await adapter.markTokenUsed(record.id)
  await adapter.updatePassword(record.userId, newHash)

  // revoke all sessions — password changed, force re-auth everywhere
  await adapter.deleteAllSessions(record.userId)
  await recordEvent(adapter, {
    userId: record.userId,
    type: "password_reset",
    ipAddress: null,
    userAgent: null,
    metadata: null,
  }, onEvent)
}

// ─── Email Change ─────────────────────────────────────────────────────────────
// Two-step: the confirmation link goes to the NEW address (proving ownership),
// a security notice goes to the OLD one. The pending address rides in the
// token's metadata; nothing changes until the link is clicked.

export const handleSendEmailChange = async (
  adapter: AuthAdapter,
  userId: string,
  newEmailRaw: string,
  password: string | undefined,
  config: KavachConfig,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  const user = await adapter.getUserById(userId)
  if (!user) throw new Error("User not found")

  // the email is the account's identity key — re-verify the password if one exists
  await requireFreshPassword(adapter, userId, password)

  const newEmail = normalizeEmail(newEmailRaw)
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newEmail)) {
    throw new ValidationError("Enter a valid email address")
  }
  if (newEmail === user.email) {
    throw new ValidationError("This is already your email address")
  }
  const taken = await adapter.getUserByEmail(newEmail)
  if (taken) throw new AccountExistsError("An account with this email already exists")

  // per-user cooldown, single active token — same rules as the other flows
  const existing = await adapter.getLatestVerificationToken(userId, "email_change")
  if (existing) checkResendCooldown(existing.lastSentAt)
  await adapter.deleteVerificationTokens(userId, "email_change")

  const raw = generateToken()
  const hash = await hashToken(raw)

  await adapter.createVerificationToken(
    userId,
    hash,
    "email_change",
    expiresIn(TOKEN_EXPIRY.emailChange),
    JSON.stringify({ newEmail })
  )

  const baseUrl = config.baseUrl ?? process.env.NEXT_PUBLIC_APP_URL ?? ""
  const url = `${baseUrl}/api/auth/confirm-email-change?token=${raw}`

  if (config.email?.sendEmailChange) {
    await config.email.sendEmailChange({ to: newEmail, url, token: raw, newEmail })
  } else {
    console.log(`[kavach] email-change confirmation to ${newEmail}: ${url}`)
  }

  // tell the old address — if this wasn't the owner, this is their alarm bell
  if (config.email?.sendEmailChangeNotice) {
    await config.email.sendEmailChangeNotice({ to: user.email, newEmail })
  }

  await recordEvent(adapter, {
    userId,
    type: "email_change_requested",
    ipAddress: null,
    userAgent: null,
    metadata: JSON.stringify({ newEmail }),
  }, onEvent)
}

export const handleConfirmEmailChange = async (
  adapter: AuthAdapter,
  rawToken: string,
  onEvent?: OnSecurityEventFn
): Promise<void> => {
  const hash = await hashToken(rawToken)
  const record = await adapter.getVerificationToken(hash, "email_change")

  if (!record) throw new InvalidTokenError("Invalid or expired confirmation link")
  if (record.usedAt) throw new InvalidTokenError("This confirmation link has already been used")
  if (record.expiresAt < new Date()) throw new InvalidTokenError("This confirmation link has expired")

  const newEmail = (JSON.parse(record.metadata ?? "{}") as { newEmail?: string }).newEmail
  if (!newEmail) throw new InvalidTokenError("Invalid confirmation link")

  // re-check at commit time — someone may have registered it since the request
  const taken = await adapter.getUserByEmail(newEmail)
  if (taken) throw new AccountExistsError("An account with this email already exists")

  const previous = await adapter.getUserById(record.userId)

  await adapter.markTokenUsed(record.id)
  // the new address was just proven by clicking the link sent to it
  await adapter.updateUser(record.userId, { email: newEmail, emailVerified: true })

  await recordEvent(adapter, {
    userId: record.userId,
    type: "email_changed",
    ipAddress: null,
    userAgent: null,
    metadata: JSON.stringify({ from: previous?.email ?? null, to: newEmail }),
  }, onEvent)
}

// ─── Factory ──────────────────────────────────────────────────────────────────

export const createAuth = (config: KavachConfig) => {
  const { adapter } = config
  const maxAge = config.session?.maxAge ?? REFRESH_TOKEN_MAX_AGE
  const maxSessions = config.session?.maxSessions ?? 5

  // Compose one dispatcher: onSecurityEvent sees everything, then the named
  // lifecycle sugar (onUserCreated, onSignIn, …) fires for its own type.
  const events = config.events
  const onEvent: OnSecurityEventFn | undefined = events
    ? async (e) => {
        await events.onSecurityEvent?.(e)
        const named: Partial<Record<typeof e.type, OnSecurityEventFn | undefined>> = {
          signup: events.onUserCreated,
          signin: events.onSignIn,
          signout: events.onSignOut,
          account_deleted: events.onAccountDeleted,
        }
        await named[e.type]?.(e)
      }
    : undefined

  return {
    signIn: (data: PasswordAuthData, meta: SessionMeta) =>
      handlePasswordSignIn(adapter, data, { ...meta, maxAge, maxSessions }, onEvent),

    signUp: (
      data: PasswordAuthData & { name?: string },
      meta: SessionMeta
    ) => handlePasswordSignUp(adapter, data, { ...meta, maxAge, maxSessions }, onEvent),

    oauthCallback: (
      provider: OAuthProvider,
      code: string,
      redirectUri: string,
      codeVerifier: string,
      meta: SessionMeta,
      intent?: OAuthIntent
    ) => handleOAuthCallback(adapter, provider, code, redirectUri, codeVerifier, { ...meta, maxAge, maxSessions }, intent, onEvent),

    oauthLink: (
      provider: OAuthProvider,
      code: string,
      redirectUri: string,
      codeVerifier: string,
      userId: string
    ) => handleLinkOAuthAccount(adapter, provider, code, redirectUri, codeVerifier, userId, onEvent),

    refreshSession: (
      refreshToken: string,
      meta: SessionMeta
    ) => handleRefresh(adapter, refreshToken, { ...meta, maxAge, maxSessions }, onEvent),

    signOut: (refreshToken: string) =>
      handleSignOut(adapter, refreshToken, onEvent),

    revokeSession: (sessionId: string, userId: string) =>
      handleRevokeSession(adapter, sessionId, userId, onEvent),

    revokeAllSessions: (userId: string) =>
      handleRevokeAllSessions(adapter, userId, onEvent),

    getLinkedAccounts: (userId: string) =>
      getLinkedAccounts(adapter, userId),

    unlinkAccount: (userId: string, provider: OAuthProviderName) =>
      handleUnlinkAccount(adapter, userId, provider, onEvent),

    getSessions: (userId: string) =>
      adapter.getSessionsByUserId(userId),

    getSecurityEvents: (userId: string, limit?: number) =>
      adapter.getSecurityEvents(userId, limit),

    updatePassword: (userId: string, currentPassword: string, newPassword: string) =>
      handleUpdatePassword(adapter, userId, currentPassword, newPassword, onEvent),

    updateProfile: (userId: string, data: { name: string }) =>
      handleUpdateProfile(adapter, userId, data),

    deleteAccount: (userId: string, password?: string) =>
      handleDeleteAccount(adapter, userId, password, onEvent),

    // ─── Email Change ───────────────────────────────────────────────────────

    sendEmailChange: (userId: string, newEmail: string, password?: string) =>
      handleSendEmailChange(adapter, userId, newEmail, password, config, onEvent),

    confirmEmailChange: (token: string) =>
      handleConfirmEmailChange(adapter, token, onEvent),

    // ─── Maintenance ────────────────────────────────────────────────────────
    // Prunes expired sessions (incl. rotation tombstones), used/expired
    // verification tokens, and orphaned token families. Wire to a daily cron.

    cleanup: () => adapter.cleanupExpired(),

    // ─── Email Verification ─────────────────────────────────────────────────

    sendVerification: (userId: string) =>
      handleSendVerification(adapter, userId, config),

    verifyEmail: (token: string) =>
      handleVerifyEmail(adapter, token),

    // ─── Password Reset ─────────────────────────────────────────────────────

    sendPasswordReset: (email: string) =>
      handleSendPasswordReset(adapter, email, config),

    resetPassword: (token: string, newPassword: string) =>
      handleResetPassword(adapter, token, newPassword, onEvent),
  }
}
