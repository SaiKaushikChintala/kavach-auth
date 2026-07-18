# Kavach

**Self-hosted, full-stack authentication for Next.js.** Password and OAuth
sign-in, sessions, email verification, and password reset — all living in your
database and your codebase. No third-party auth service, no per-user pricing.

_Kavach (कवच) means "shield" in Sanskrit._

**[Documentation](https://kavach-auth-docs.vercel.app)** · **[Source](https://github.com/SaiKaushikChintala/kavach-auth)**

## Why Kavach

- **You own everything.** Users, sessions, and signing keys live in your
  PostgreSQL database and your environment — never a vendor silo.
- **Not a black box.** The auth code ships as source in your repo. Read it,
  audit it, change it.
- **Batteries included, but headless.** Secure defaults plus drop-in sign-in and
  account-management UI you can restyle to match your design system.
- **Built for modern Next.js.** App Router, edge-verified sessions, Server
  Components, and Server Actions.

## Features

- Password authentication with Argon2id hashing and a server-side strength policy
- Six OAuth 2.0 providers — Google, GitHub, Facebook, Apple, Microsoft, and
  LinkedIn — with `state` on every flow and PKCE wherever the provider
  supports it
- A generic OIDC provider for any issuer with a discovery document — Okta,
  Auth0, Keycloak, Microsoft Entra, and most corporate IdPs
- Built-in, pluggable rate limiting (database-backed by default) that throttles
  sign-in before the password hash even runs
- Explicit account linking — connect password and multiple OAuth providers to
  one account from the account UI (no unsafe auto-merging by shared email)
- RS256 JWT access tokens verified at the edge with zero per-request database hits
- Rotating refresh tokens with token-family replay detection — plus a short
  reuse-grace window so multi-tab races never sign users out
- Security-event audit log (sign-ins, replay detections, password changes)
  with an `onSecurityEvent` hook plus named lifecycle callbacks
  (`onUserCreated`, `onSignIn`, …) for welcome emails, CRMs, and alerting
- Device list with geo location ("Chrome on Windows · Hyderabad, IN") from
  edge headers, and branded HTML emails out of the box
- One session per device, with a list-and-revoke UI
- Email verification, password reset, and a verified email-change flow via
  Resend, with a console fallback in development
- Zero-disruption signing-key rotation — `kid`-tagged tokens verified against
  a current + previous keyset
- Password re-authentication on the highest-stakes actions (delete account,
  change email); unlinking a provider is unguarded beyond never leaving the
  account with zero sign-in methods
- A scheduled cleanup job that prunes expired sessions and tokens
- Prisma (default) or Drizzle against the same schema — switch in one line
- CSRF double-submit cookie and Origin checks on every mutating request

## Requirements

- Node.js 20+
- A PostgreSQL database (Neon, Supabase, Railway, or local)
- An RS256 key pair (generated below)
- A [Resend](https://resend.com) API key for verification and password-reset email
- OAuth credentials for any providers you enable

## Getting started

### 1. Clone and install

```bash
git clone https://github.com/SaiKaushikChintala/kavach-auth my-app
cd my-app
pnpm install
```

### 2. Configure the environment

```bash
cp .env.example .env
```

Generate an RS256 key pair in **PKCS#8** format:

```bash
openssl genpkey -algorithm RSA -pkcs8 -out private.pem -pkeyopt rsa_keygen_bits:2048
openssl pkey -in private.pem -pubout -out public.pem
```

Paste each key into `KAVACH_PRIVATE_KEY` / `KAVACH_PUBLIC_KEY` as a single line,
with a literal `\n` in place of every newline. Then set `DATABASE_URL`, and add
the OAuth and email credentials for anything you enable.

### 3. Create the schema and run

Push the schema, then start the app:

```bash
pnpm prisma db push     # Prisma
pnpm drizzle-kit push   # Drizzle
```

```bash
pnpm dev
```

Open [http://localhost:3000](http://localhost:3000).

## Configuration

Everything is wired up in **`kavach.config.ts`** — the database adapter, the
enabled providers, session policy, route paths, and the email senders. Enable a
provider by adding it with its credentials:

```ts
import { defineConfig, google, github, password } from "@/lib/auth"
import { createPrismaAdapter } from "@/lib/auth/adapters/prisma"
import { prisma } from "@/lib/prisma"

export const kavach = defineConfig({
  adapter: createPrismaAdapter(prisma),
  providers: [
    password(),
    google({ clientId: process.env.GOOGLE_CLIENT_ID!, clientSecret: process.env.GOOGLE_CLIENT_SECRET! }),
    github({ clientId: process.env.GITHUB_CLIENT_ID!, clientSecret: process.env.GITHUB_CLIENT_SECRET! }),
  ],
})
```

Each provider's redirect URI is `{NEXT_PUBLIC_APP_URL}/api/auth/callback/{provider}`.

## Prisma or Drizzle

Kavach ships both adapters against the same schema. Prisma is the default; to use
Drizzle instead, swap the adapter in `kavach.config.ts`:

```ts
import { createDrizzleAdapter } from "@/lib/auth/adapters/drizzle"
import { db } from "@/lib/drizzle"
import { schema } from "@/drizzle/schema"

adapter: createDrizzleAdapter(db, schema),
```

Then create the tables with `pnpm drizzle-kit push`. You only keep the ORM you use.

## Email

Verification and password-reset emails are sent through
[Resend](https://resend.com). Add your key:

```bash
RESEND_API_KEY="re_..."
EMAIL_FROM="you@yourdomain.com"   # defaults to onboarding@resend.dev
```

Email sending lives in `lib/email.ts`.

## Security

- Argon2id password hashing (OWASP parameters), compared in constant time
- RS256 JWTs — the private key never leaves the server; the public key verifies
  at the edge
- Refresh-token rotation with token-family replay detection: a reused token
  revokes the entire family and signs the user out everywhere — with a 10 s
  reuse-grace window so a benign two-tab race returns the already-issued
  successor instead
- A persisted security-event audit trail (`SecurityEvent` model) covering
  sign-ins, replay detections, fingerprint changes, password changes, and
  session revocations, plus an `events.onSecurityEvent` config hook
- Single-use, SHA-256-hashed verification and reset tokens, with per-user cooldowns
- CSRF double-submit cookie plus Origin/Referer checks on every mutation
- `state` on every OAuth flow, plus PKCE on the providers that support it
  (Google, GitHub, Microsoft, Apple — Facebook and LinkedIn don't offer PKCE
  in the server-side flow)
- Signing-key rotation: every JWT carries a `kid`; verification runs against
  the current key plus `KAVACH_PUBLIC_KEY_PREVIOUS` during a rotation window,
  so swapping keys never signs anyone out
- Destructive operations (delete account, unlink a provider, change email)
  require the account's password fresh — a logged-in browser alone isn't enough
- Email changes confirm via the new address and notify the old one

Rate limiting ships built-in and pluggable: sign-in (throttled **before** the
Argon2 hash), sign-up, and the email routes are capped per-IP and per-account.
The template uses the database-backed limiter (no extra service); swap
`memoryRateLimiter()` for single-node, plug in Upstash for multi-region, or
delete the `rateLimit` block to disable it. Tune the limits via
`rateLimit.rules`.

## Documentation

Full documentation — configuration, per-provider setup, the server and client
APIs, theming, and the security model — is available at
[kavach-auth-docs.vercel.app](https://kavach-auth-docs.vercel.app).

## License

MIT © Sai Kaushik Chintala
