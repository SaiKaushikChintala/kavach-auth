// kavach.config.ts — single place to configure auth

import { defineConfig, google, github, password, databaseRateLimiter } from "@/lib/auth";
import { createPrismaAdapter } from "@/lib/auth/adapters/prisma";

import { prisma } from "@/lib/prisma";
import {
  sendVerification,
  sendPasswordReset,
  sendEmailChange,
  sendEmailChangeNotice,
} from "@/lib/auth-emails";
import {
  AFTER_SIGN_IN_PATH,
  AFTER_SIGN_OUT_PATH,
  SIGN_IN_PATH,
  SIGN_UP_PATH,
} from "@/lib/routes";

// ─── Using Drizzle instead of Prisma? Swap the two lines above for: ──────────
//   import { createDrizzleAdapter } from "@/lib/auth/adapters/drizzle";
//   import { db } from "@/lib/drizzle";
//   import { schema } from "@/drizzle/schema";
// and set `const adapter = createDrizzleAdapter(db, schema)` below.

const adapter = createPrismaAdapter(prisma);

export const kavach = defineConfig({
  adapter,

  providers: [
    password(),
    google({
      clientId: process.env.GOOGLE_CLIENT_ID!,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
    }),
    github({
      clientId: process.env.GITHUB_CLIENT_ID!,
      clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    }),
  ],

  session: {
    maxAge: 60 * 60 * 24 * 30, // 30 days
    maxSessions: 5,
  },

  // Throttles sign-in (before the Argon2 hash), sign-up, and the email routes.
  // Uses your database — no extra service. Swap for memoryRateLimiter() on a
  // single-node deploy, plug in Upstash for multi-region (see lib/auth/
  // rate-limit/index.ts), or delete this block to disable rate limiting.
  rateLimit: {
    limiter: databaseRateLimiter(adapter),
  },

  pages: {
    signIn: SIGN_IN_PATH,
    signUp: SIGN_UP_PATH,
    afterSignIn: AFTER_SIGN_IN_PATH,
    afterSignOut: AFTER_SIGN_OUT_PATH,
  },

  baseUrl: process.env.NEXT_PUBLIC_APP_URL ?? "http://localhost:3000",

  // Transactional email callbacks — defined in lib/auth-emails.ts. They render
  // the shared branded template and send via Resend (console fallback in dev).
  email: {
    sendVerification,
    sendPasswordReset,
    sendEmailChange,
    sendEmailChangeNotice,
  },
});
