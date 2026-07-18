// lib/auth/adapters/drizzle.ts
// Generic over the drizzle db instance — works with pg, mysql, sqlite, d1

import { eq, and, isNull, isNotNull, desc, lt, or, notExists, sql } from "drizzle-orm"

import {
  AuthAdapter,
  CreateSecurityEventData,
  CreateSessionData,
  CreateUserData,
  LinkedAccount,
  OAuthProviderName,
  Password,
  SecurityEvent,
  Session,
  TokenFamily,
  User,
  VerificationToken,
  VerificationTokenType,
} from "../types"

// ─── Schema Type ──────────────────────────────────────────────────────────────
// Users import this type and pass their schema tables

export type DrizzleSchema = {
  users: any
  passwords: any
  sessions: any
  tokenFamilies: any
  accounts: any
  verificationTokens: any
  securityEvents: any
  rateLimits: any
}

export type DrizzleDb = {
  insert: (table: any) => any
  select: () => any
  update: (table: any) => any
  delete: (table: any) => any
}

export const createDrizzleAdapter = (
  db: DrizzleDb,
  schema: DrizzleSchema
): AuthAdapter => {
  const { users, passwords, sessions, tokenFamilies, accounts, verificationTokens, securityEvents, rateLimits } = schema

  return {

    // ─── User ─────────────────────────────────────────────────────────────────

    createUser: async (data: CreateUserData): Promise<User> => {
      const result = await db.insert(users).values(data).returning()
      return result[0]
    },

    getUserById: async (id: string): Promise<User | null> => {
      const result = await db.select().from(users).where(eq(users.id, id))
      return result[0] ?? null
    },

    getUserByEmail: async (email: string): Promise<User | null> => {
      const result = await db.select().from(users).where(eq(users.email, email))
      return result[0] ?? null
    },

    // ─── Password ─────────────────────────────────────────────────────────────

    findPassword: async (userId: string): Promise<Password | null> => {
      const result = await db.select().from(passwords).where(eq(passwords.userId, userId))
      return result[0] ?? null
    },

    createPassword: async (userId: string, hash: string): Promise<void> => {
      await db.insert(passwords).values({ userId, hash })
    },

    updatePassword: async (userId: string, hash: string): Promise<void> => {
      await db
        .update(passwords)
        .set({ hash, updatedAt: new Date() })
        .where(eq(passwords.userId, userId))
    },

    // ─── Session ──────────────────────────────────────────────────────────────

    createSession: async (data: CreateSessionData): Promise<Session> => {
      const result = await db.insert(sessions).values({
        userId: data.userId,
        token: data.token,
        tokenFamily: data.tokenFamily,
        deviceId: data.deviceId,
        userAgent: data.userAgent,
        ipAddress: data.ipAddress,
        location: data.location,
        fingerprint: data.fingerprint,
        expiresAt: data.expiresAt,
        lastUsedAt: new Date(),
      }).returning()
      return result[0]
    },

    getSession: async (token: string): Promise<Session | null> => {
      const result = await db.select().from(sessions).where(eq(sessions.token, token))
      return result[0] ?? null
    },

    markSessionRotated: async (id: string): Promise<void> => {
      await db
        .update(sessions)
        .set({ rotatedAt: new Date() })
        .where(eq(sessions.id, id))
    },

    deleteSession: async (token: string): Promise<void> => {
      await db.delete(sessions).where(eq(sessions.token, token))
    },

    deleteSessionById: async (id: string): Promise<void> => {
      await db.delete(sessions).where(eq(sessions.id, id))
    },

    deleteAllSessions: async (userId: string): Promise<void> => {
      await db.delete(sessions).where(eq(sessions.userId, userId))
    },

    deleteSessionsByDevice: async (userId: string, deviceId: string): Promise<void> => {
      await db.delete(sessions).where(
        and(eq(sessions.userId, userId), eq(sessions.deviceId, deviceId))
      )
    },

    // Only live sessions — rotated rows are kept for replay detection but must
    // never show up in the session list or count toward the maxSessions cap.
    getSessionsByUserId: async (userId: string): Promise<Session[]> => {
      return db.select().from(sessions).where(
        and(eq(sessions.userId, userId), isNull(sessions.rotatedAt))
      )
    },

    // ─── Token Family ─────────────────────────────────────────────────────────

    createTokenFamily: async (userId: string): Promise<TokenFamily> => {
      const result = await db.insert(tokenFamilies).values({ userId }).returning()
      return result[0]
    },

    getTokenFamily: async (id: string): Promise<TokenFamily | null> => {
      const result = await db.select().from(tokenFamilies).where(eq(tokenFamilies.id, id))
      return result[0] ?? null
    },

    revokeTokenFamily: async (id: string): Promise<void> => {
      await db
        .update(tokenFamilies)
        .set({ revokedAt: new Date() })
        .where(eq(tokenFamilies.id, id))
    },

    // ─── OAuth Accounts ───────────────────────────────────────────────────────

    linkOAuthAccount: async (
      userId: string,
      provider: OAuthProviderName,
      providerAccountId: string
    ): Promise<void> => {
      await db.insert(accounts)
        .values({ userId, provider, providerAccountId })
        .onConflictDoUpdate({
          target: [accounts.provider, accounts.providerAccountId],
          set: { userId },
        })
    },

    unlinkOAuthAccount: async (
      userId: string,
      provider: OAuthProviderName
    ): Promise<void> => {
      await db.delete(accounts).where(
        and(eq(accounts.userId, userId), eq(accounts.provider, provider))
      )
    },

    getLinkedAccounts: async (userId: string): Promise<LinkedAccount[]> => {
      return db.select().from(accounts).where(eq(accounts.userId, userId))
    },

    getAccountByProvider: async (
      provider: OAuthProviderName,
      providerAccountId: string
    ): Promise<LinkedAccount | null> => {
      const result = await db.select().from(accounts).where(
        and(
          eq(accounts.provider, provider),
          eq(accounts.providerAccountId, providerAccountId)
        )
      )
      return result[0] ?? null
    },

    // ─── Verification Tokens ─────────────────────────────────────────────────

    createVerificationToken: async (
      userId: string,
      tokenHash: string,
      type: VerificationTokenType,
      expiresAt: Date,
      metadata: string | null = null
    ): Promise<VerificationToken> => {
      const result = await db.insert(verificationTokens)
        .values({ userId, token: tokenHash, type, expiresAt, metadata })
        .returning()
      return result[0]
    },

    getVerificationToken: async (
      token: string,
      type: VerificationTokenType
    ): Promise<VerificationToken | null> => {
      const result = await db.select().from(verificationTokens).where(
        and(
          eq(verificationTokens.token, token),
          eq(verificationTokens.type, type),
          isNull(verificationTokens.usedAt)
        )
      )
      return result[0] ?? null
    },

    getLatestVerificationToken: async (
      userId: string,
      type: VerificationTokenType
    ): Promise<VerificationToken | null> => {
      const result = await db.select().from(verificationTokens).where(
        and(
          eq(verificationTokens.userId, userId),
          eq(verificationTokens.type, type)
        )
      ).orderBy(desc(verificationTokens.createdAt)).limit(1)
      return result[0] ?? null
    },

    markTokenUsed: async (id: string): Promise<void> => {
      await db.update(verificationTokens)
        .set({ usedAt: new Date() })
        .where(eq(verificationTokens.id, id))
    },

    deleteVerificationTokens: async (
      userId: string,
      type: VerificationTokenType
    ): Promise<void> => {
      await db.delete(verificationTokens).where(
        and(
          eq(verificationTokens.userId, userId),
          eq(verificationTokens.type, type)
        )
      )
    },

    // ─── User Update ─────────────────────────────────────────────────────────

    updateUser: async (
      id: string,
      data: Partial<Pick<User, "email" | "emailVerified" | "name" | "image">>
    ): Promise<User> => {
      const result = await db.update(users)
        .set(data)
        .where(eq(users.id, id))
        .returning()
      return result[0]
    },

    deleteUser: async (id: string): Promise<void> => {
      await db.delete(users).where(eq(users.id, id))
    },

    // ─── Security Events ──────────────────────────────────────────────────

    createSecurityEvent: async (data: CreateSecurityEventData): Promise<void> => {
      await db.insert(securityEvents).values(data)
    },

    getSecurityEvents: async (userId: string, limit = 50): Promise<SecurityEvent[]> => {
      return db.select().from(securityEvents)
        .where(eq(securityEvents.userId, userId))
        .orderBy(desc(securityEvents.createdAt))
        .limit(limit)
    },

    // ─── Rate Limiting ────────────────────────────────────────────────────

    incrementRateLimit: async (key: string, windowSec: number) => {
      // Fixed window: bucket the key by window; the conflict-update increment
      // is atomic under concurrent requests.
      const windowMs = windowSec * 1000
      const resetAt = new Date((Math.floor(Date.now() / windowMs) + 1) * windowMs)
      const bucketKey = `${key}:${resetAt.getTime()}`
      const [row] = await db.insert(rateLimits)
        .values({ key: bucketKey, count: 1, expiresAt: resetAt })
        .onConflictDoUpdate({
          target: rateLimits.key,
          set: { count: sql`${rateLimits.count} + 1` },
        })
        .returning()
      return { count: row.count as number, resetAt }
    },

    // ─── Maintenance ──────────────────────────────────────────────────────

    cleanupExpired: async () => {
      const now = new Date()
      // expired sessions — includes rotation tombstones past their expiry
      const deletedSessions = await db.delete(sessions)
        .where(lt(sessions.expiresAt, now))
        .returning()
      // used or expired verification tokens
      const deletedTokens = await db.delete(verificationTokens)
        .where(or(
          lt(verificationTokens.expiresAt, now),
          isNotNull(verificationTokens.usedAt)
        ))
        .returning()
      // families whose sessions are all gone
      const deletedFamilies = await db.delete(tokenFamilies)
        .where(notExists(
          db.select().from(sessions).where(eq(sessions.tokenFamily, tokenFamilies.id))
        ))
        .returning()
      // expired rate-limit windows
      const deletedRateLimits = await db.delete(rateLimits)
        .where(lt(rateLimits.expiresAt, now))
        .returning()
      return {
        sessions: deletedSessions.length,
        verificationTokens: deletedTokens.length,
        tokenFamilies: deletedFamilies.length,
        rateLimits: deletedRateLimits.length,
      }
    },
  }
}
