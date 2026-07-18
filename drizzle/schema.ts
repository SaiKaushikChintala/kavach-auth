// drizzle/schema.ts
// Drizzle schema for Kavach — the alternative to prisma/schema.prisma.
//
// Table and column names deliberately match the Prisma models (PascalCase
// tables, camelCase columns) so the Drizzle adapter is a drop-in replacement
// that runs against the exact same PostgreSQL tables. Pick ONE ORM per app.
//
// Generate migrations with:  pnpm drizzle-kit generate
// Apply them with:           pnpm drizzle-kit migrate   (or `push` in dev)

import {
  pgTable,
  text,
  boolean,
  integer,
  timestamp,
  index,
  unique,
} from "drizzle-orm/pg-core"

// Prisma defaults ids to cuid(); Drizzle generates them app-side here. Any
// collision-resistant string works — the column type is just text.
const id = () => text("id").primaryKey().$defaultFn(() => crypto.randomUUID())

// ─── User ─────────────────────────────────────────────────────────────────────

export const users = pgTable(
  "User",
  {
    id: id(),
    email: text("email").notNull().unique(),
    emailVerified: boolean("emailVerified").notNull().default(false),
    name: text("name"),
    firstName: text("firstName"),
    lastName: text("lastName"),
    image: text("image"),
    username: text("username").unique(),
    locale: text("locale"),
    createdAt: timestamp("createdAt").notNull().defaultNow(),
  },
  (t) => [index("User_email_idx").on(t.email)],
)

// ─── Password ─────────────────────────────────────────────────────────────────
// Separate table — OAuth-only users have no row here

export const passwords = pgTable("Password", {
  id: id(),
  userId: text("userId")
    .notNull()
    .unique()
    .references(() => users.id, { onDelete: "cascade" }),
  hash: text("hash").notNull(), // Argon2id hash — never store plain text
  createdAt: timestamp("createdAt").notNull().defaultNow(),
  // Generated app-side (not via a DB default) so it works against Prisma's
  // tables too — Prisma's @updatedAt sets this in the client, leaving the
  // physical column with no DB default. $defaultFn covers inserts, $onUpdate
  // covers writes.
  updatedAt: timestamp("updatedAt")
    .notNull()
    .$defaultFn(() => new Date())
    .$onUpdate(() => new Date()),
})

// ─── Token Family ─────────────────────────────────────────────────────────────
// Groups refresh tokens — if one is replayed, the whole family is revoked

export const tokenFamilies = pgTable(
  "TokenFamily",
  {
    id: id(),
    userId: text("userId")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    createdAt: timestamp("createdAt").notNull().defaultNow(),
    revokedAt: timestamp("revokedAt"),
  },
  (t) => [index("TokenFamily_userId_idx").on(t.userId)],
)

// ─── Session ──────────────────────────────────────────────────────────────────

export const sessions = pgTable(
  "Session",
  {
    id: id(),
    userId: text("userId")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    token: text("token").notNull().unique(), // refresh token — raw value
    tokenFamily: text("tokenFamily")
      .notNull()
      .references(() => tokenFamilies.id, { onDelete: "cascade" }),
    deviceId: text("deviceId"), // persistent per-browser-profile id
    userAgent: text("userAgent"),
    ipAddress: text("ipAddress"),
    location: text("location"), // "City, CC" from edge geo headers — display only
    fingerprint: text("fingerprint"), // SHA-256(userAgent + ipAddress)
    rotatedAt: timestamp("rotatedAt"), // set when rotated on refresh; replay = theft
    lastUsedAt: timestamp("lastUsedAt").notNull().defaultNow(),
    expiresAt: timestamp("expiresAt").notNull(),
    createdAt: timestamp("createdAt").notNull().defaultNow(),
  },
  (t) => [
    index("Session_userId_idx").on(t.userId),
    index("Session_token_idx").on(t.token),
    index("Session_tokenFamily_idx").on(t.tokenFamily),
    index("Session_userId_deviceId_idx").on(t.userId, t.deviceId),
  ],
)

// ─── OAuth Account ────────────────────────────────────────────────────────────
// One row per provider per user — a user can have multiple linked accounts

export const accounts = pgTable(
  "Account",
  {
    id: id(),
    userId: text("userId")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    provider: text("provider").notNull(),
    providerAccountId: text("providerAccountId").notNull(),
    createdAt: timestamp("createdAt").notNull().defaultNow(),
  },
  (t) => [
    unique("Account_provider_providerAccountId_key").on(t.provider, t.providerAccountId),
    index("Account_userId_idx").on(t.userId),
    index("Account_provider_providerAccountId_idx").on(t.provider, t.providerAccountId),
  ],
)

// ─── Verification Token ───────────────────────────────────────────────────────
// Email verification + password reset. Only the SHA-256 hash is stored.

export const verificationTokens = pgTable(
  "VerificationToken",
  {
    id: id(),
    userId: text("userId")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    token: text("token").notNull().unique(), // SHA-256 hash of the raw token
    type: text("type").notNull(), // "email_verification" | "password_reset" | "email_change"
    metadata: text("metadata"), // JSON payload — e.g. {"newEmail":"..."} for email_change
    expiresAt: timestamp("expiresAt").notNull(),
    usedAt: timestamp("usedAt"), // set on use — tokens are single-use
    lastSentAt: timestamp("lastSentAt").notNull().defaultNow(),
    createdAt: timestamp("createdAt").notNull().defaultNow(),
  },
  (t) => [
    index("VerificationToken_userId_type_idx").on(t.userId, t.type),
    index("VerificationToken_token_idx").on(t.token),
    index("VerificationToken_lastSentAt_idx").on(t.lastSentAt),
  ],
)

// ─── Security Event ───────────────────────────────────────────────────────────
// Audit trail — sign-ins, replay detections, password changes, revocations.

export const securityEvents = pgTable(
  "SecurityEvent",
  {
    id: id(),
    userId: text("userId")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    type: text("type").notNull(), // "signin" | "token_replay" | "password_changed" | ...
    ipAddress: text("ipAddress"),
    userAgent: text("userAgent"),
    metadata: text("metadata"), // JSON — e.g. {"method":"google"}
    createdAt: timestamp("createdAt").notNull().defaultNow(),
  },
  (t) => [index("SecurityEvent_userId_createdAt_idx").on(t.userId, t.createdAt)],
)

// ─── Rate Limit ───────────────────────────────────────────────────────────────
// Fixed-window counters for the database rate limiter. Pruned by the cron.

export const rateLimits = pgTable(
  "RateLimit",
  {
    key: text("key").primaryKey(),
    count: integer("count").notNull().default(0),
    expiresAt: timestamp("expiresAt").notNull(),
  },
  (t) => [index("RateLimit_expiresAt_idx").on(t.expiresAt)],
)

// The shape the Drizzle adapter expects — pass this to createDrizzleAdapter.
export const schema = { users, passwords, sessions, tokenFamilies, accounts, verificationTokens, securityEvents, rateLimits }
