// lib/auth/adapters/prisma.ts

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

// Structural subset of a Prisma Client. We avoid importing `PrismaClient` from
// `@prisma/client` directly: under Prisma 7's `prisma-client` generator the
// model-aware client is emitted to a project-specific output path, not the
// `@prisma/client` package. Any generated client (v6 or v7) structurally
// satisfies this, and every result below is cast to the adapter's own types.
// Each Prisma model delegate (User, Session, Account, ...) has a
// structurally different `data`/`where` shape; a single non-generic bridge
// type can't describe all of them without `any`. Every call site below casts
// its result to the adapter's own types, so this doesn't leak into
// consumer-facing types. (`any` here is allowed via eslint.config.mjs.)
type PrismaDelegate = {
  create: (args: any) => Promise<any>
  findUnique: (args: any) => Promise<any>
  findFirst: (args: any) => Promise<any>
  findMany: (args: any) => Promise<any>
  update: (args: any) => Promise<any>
  upsert: (args: any) => Promise<any>
  delete: (args: any) => Promise<any>
  deleteMany: (args: any) => Promise<any>
}

export type PrismaClientLike = {
  user: PrismaDelegate
  password: PrismaDelegate
  session: PrismaDelegate
  tokenFamily: PrismaDelegate
  account: PrismaDelegate
  verificationToken: PrismaDelegate
  securityEvent: PrismaDelegate
  rateLimit: PrismaDelegate
}

export const createPrismaAdapter = (prisma: PrismaClientLike): AuthAdapter => ({

  // ─── User ───────────────────────────────────────────────────────────────────

  createUser: (data: CreateUserData): Promise<User> =>
    prisma.user.create({ data }) as Promise<User>,

  getUserById: (id: string): Promise<User | null> =>
    prisma.user.findUnique({ where: { id } }) as Promise<User | null>,

  getUserByEmail: (email: string): Promise<User | null> =>
    prisma.user.findUnique({ where: { email } }) as Promise<User | null>,

  // ─── Password ───────────────────────────────────────────────────────────────

  findPassword: (userId: string): Promise<Password | null> =>
    prisma.password.findUnique({ where: { userId } }) as Promise<Password | null>,

  createPassword: async (userId: string, hash: string): Promise<void> => {
    await prisma.password.create({ data: { userId, hash } })
  },

  updatePassword: async (userId: string, hash: string): Promise<void> => {
    await prisma.password.upsert({
      where: { userId },
      create: { userId, hash },
      update: { hash },
    })
  },

  // ─── Session ────────────────────────────────────────────────────────────────

  createSession: (data: CreateSessionData): Promise<Session> =>
    prisma.session.create({
      data: {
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
      },
    }) as Promise<Session>,

  getSession: (token: string): Promise<Session | null> =>
    prisma.session.findUnique({ where: { token } }) as Promise<Session | null>,

  markSessionRotated: async (id: string): Promise<void> => {
    await prisma.session.update({
      where: { id },
      data: { rotatedAt: new Date() },
    })
  },

  deleteSession: async (token: string): Promise<void> => {
    await prisma.session.delete({ where: { token } })
  },

  deleteSessionById: async (id: string): Promise<void> => {
    await prisma.session.delete({ where: { id } })
  },

  deleteAllSessions: async (userId: string): Promise<void> => {
    await prisma.session.deleteMany({ where: { userId } })
  },

  deleteSessionsByDevice: async (userId: string, deviceId: string): Promise<void> => {
    await prisma.session.deleteMany({ where: { userId, deviceId } })
  },

  // Only live sessions — rotated rows are kept for replay detection but must
  // never show up in the session list or count toward the maxSessions cap.
  getSessionsByUserId: (userId: string): Promise<Session[]> =>
    prisma.session.findMany({
      where: { userId, rotatedAt: null },
      orderBy: { lastUsedAt: "desc" },
    }) as Promise<Session[]>,

  // ─── Token Family ────────────────────────────────────────────────────────────

  createTokenFamily: (userId: string): Promise<TokenFamily> =>
    prisma.tokenFamily.create({ data: { userId } }) as Promise<TokenFamily>,

  getTokenFamily: (id: string): Promise<TokenFamily | null> =>
    prisma.tokenFamily.findUnique({ where: { id } }) as Promise<TokenFamily | null>,

  revokeTokenFamily: async (id: string): Promise<void> => {
    await prisma.tokenFamily.update({
      where: { id },
      data: { revokedAt: new Date() },
    })
  },

  // ─── OAuth Accounts ──────────────────────────────────────────────────────────

  linkOAuthAccount: async (
    userId: string,
    provider: OAuthProviderName,
    providerAccountId: string
  ): Promise<void> => {
    await prisma.account.upsert({
      where: { provider_providerAccountId: { provider, providerAccountId } },
      create: { userId, provider, providerAccountId },
      update: { userId },
    })
  },

  unlinkOAuthAccount: async (
    userId: string,
    provider: OAuthProviderName
  ): Promise<void> => {
    await prisma.account.deleteMany({ where: { userId, provider } })
  },

  getLinkedAccounts: (userId: string): Promise<LinkedAccount[]> =>
    prisma.account.findMany({ where: { userId } }) as Promise<LinkedAccount[]>,

  getAccountByProvider: (
    provider: OAuthProviderName,
    providerAccountId: string
  ): Promise<LinkedAccount | null> =>
    prisma.account.findUnique({
      where: { provider_providerAccountId: { provider, providerAccountId } },
    }) as Promise<LinkedAccount | null>,

  // ─── Verification Tokens ─────────────────────────────────────────────────

  createVerificationToken: (
    userId: string,
    tokenHash: string,
    type: VerificationTokenType,
    expiresAt: Date,
    metadata: string | null = null
  ): Promise<VerificationToken> =>
    prisma.verificationToken.create({
      data: { userId, token: tokenHash, type, expiresAt, metadata },
    }) as Promise<VerificationToken>,

  getVerificationToken: (
    token: string,
    type: VerificationTokenType
  ): Promise<VerificationToken | null> =>
    prisma.verificationToken.findFirst({
      where: { token, type, usedAt: null },
    }) as Promise<VerificationToken | null>,

  getLatestVerificationToken: (
    userId: string,
    type: VerificationTokenType
  ): Promise<VerificationToken | null> =>
    prisma.verificationToken.findFirst({
      where: { userId, type },
      orderBy: { createdAt: "desc" },
    }) as Promise<VerificationToken | null>,

  markTokenUsed: async (id: string): Promise<void> => {
    await prisma.verificationToken.update({
      where: { id },
      data: { usedAt: new Date() },
    })
  },

  deleteVerificationTokens: async (
    userId: string,
    type: VerificationTokenType
  ): Promise<void> => {
    await prisma.verificationToken.deleteMany({ where: { userId, type } })
  },

  // ─── User Update ─────────────────────────────────────────────────────────

  updateUser: (
    id: string,
    data: Partial<Pick<User, "email" | "emailVerified" | "name" | "image">>
  ): Promise<User> =>
    prisma.user.update({ where: { id }, data }) as Promise<User>,

  deleteUser: async (id: string): Promise<void> => {
    await prisma.user.delete({ where: { id } })
  },

  // ─── Security Events ─────────────────────────────────────────────────────

  createSecurityEvent: async (data: CreateSecurityEventData): Promise<void> => {
    await prisma.securityEvent.create({ data })
  },

  getSecurityEvents: (userId: string, limit = 50): Promise<SecurityEvent[]> =>
    prisma.securityEvent.findMany({
      where: { userId },
      orderBy: { createdAt: "desc" },
      take: limit,
    }) as Promise<SecurityEvent[]>,

  // ─── Rate Limiting ────────────────────────────────────────────────────────

  incrementRateLimit: async (key: string, windowSec: number) => {
    // Fixed window: bucket the key by window so each window is its own row,
    // and the upsert's increment is atomic under concurrent requests.
    const windowMs = windowSec * 1000
    const resetAt = new Date((Math.floor(Date.now() / windowMs) + 1) * windowMs)
    const bucketKey = `${key}:${resetAt.getTime()}`
    const row = await prisma.rateLimit.upsert({
      where: { key: bucketKey },
      create: { key: bucketKey, count: 1, expiresAt: resetAt },
      update: { count: { increment: 1 } },
    })
    return { count: row.count as number, resetAt }
  },

  // ─── Maintenance ──────────────────────────────────────────────────────────

  cleanupExpired: async () => {
    const now = new Date()
    // expired sessions — includes rotation tombstones past their expiry
    const sessions = await prisma.session.deleteMany({
      where: { expiresAt: { lt: now } },
    })
    // used or expired verification tokens
    const verificationTokens = await prisma.verificationToken.deleteMany({
      where: { OR: [{ expiresAt: { lt: now } }, { usedAt: { not: null } }] },
    })
    // families whose sessions are all gone
    const tokenFamilies = await prisma.tokenFamily.deleteMany({
      where: { sessions: { none: {} } },
    })
    // expired rate-limit windows
    const rateLimits = await prisma.rateLimit.deleteMany({
      where: { expiresAt: { lt: now } },
    })
    return {
      sessions: sessions.count as number,
      verificationTokens: verificationTokens.count as number,
      tokenFamilies: tokenFamilies.count as number,
      rateLimits: rateLimits.count as number,
    }
  },
})
