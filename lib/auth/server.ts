// lib/auth/server.ts
// Server-side helpers — Server Components, Server Actions, Route Handlers
// Reads from cookies via Next.js cookies() — works in all three contexts

import { cookies } from "next/headers"
import { redirect } from "next/navigation"

import { verifyJWT } from "./jwt"
import { KavachInstance } from "./config"
import { OAuthProviderName, User } from "./types"

export type SessionData = {
  userId: string
  sessionId: string
}

// ─── getSession ───────────────────────────────────────────────────────────────

export const getSession = async (): Promise<SessionData | null> => {
  const cookieStore = await cookies()
  const accessToken = cookieStore.get("kavach-access-token")?.value

  if (!accessToken) return null

  try {
    const payload = await verifyJWT(accessToken)
    return { userId: payload.sub, sessionId: payload.jti }
  } catch {
    return null
  }
}

// ─── getUser ──────────────────────────────────────────────────────────────────

export const createServerHelpers = (kavach: KavachInstance) => {
  const getUser = async (): Promise<User | null> => {
    const session = await getSession()
    if (!session) return null
    return kavach.config.adapter.getUserById(session.userId)
  }

  // ─── requireAuth ────────────────────────────────────────────────────────────
  // Redirect to sign-in if not authenticated — use in Server Components

  const requireAuth = async (): Promise<SessionData> => {
    const session = await getSession()
    if (!session) {
      redirect(kavach.config.pages?.signIn ?? "/sign-in")
    }
    return session
  }

  // ─── signOut (Server Action) ─────────────────────────────────────────────

  const signOut = async (): Promise<void> => {
    const cookieStore = await cookies()
    const refreshToken = cookieStore.get("kavach-refresh-token")?.value
    if (refreshToken) await kavach.signOut(refreshToken)
    cookieStore.delete("kavach-access-token")
    // the refresh cookie is path-scoped — a delete must match that path or
    // the browser keeps the (now dead) cookie and retries it for 30 days
    cookieStore.delete({ name: "kavach-refresh-token", path: "/api/auth/refresh" })
    redirect(kavach.config.pages?.afterSignOut ?? "/")
  }

  // ─── updatePassword (Server Action) ──────────────────────────────────────

  const updatePassword = async (
    currentPassword: string,
    newPassword: string
  ): Promise<void> => {
    const session = await requireAuth()
    await kavach.updatePassword(session.userId, currentPassword, newPassword)
  }

  // ─── getLinkedAccounts ────────────────────────────────────────────────────

  const getLinkedAccounts = async () => {
    const session = await requireAuth()
    return kavach.getLinkedAccounts(session.userId)
  }

  // ─── unlinkAccount ────────────────────────────────────────────────────────

  const unlinkAccount = async (provider: string) => {
    const session = await requireAuth()
    await kavach.unlinkAccount(session.userId, provider as OAuthProviderName)
  }

  // ─── getSessions ──────────────────────────────────────────────────────────

  const getSessions = async () => {
    const session = await requireAuth()
    return kavach.getSessions(session.userId)
  }

  // ─── revokeSession ────────────────────────────────────────────────────────

  const revokeSession = async (sessionId: string) => {
    const session = await requireAuth()
    await kavach.revokeSession(sessionId, session.userId)
  }

  // ─── getSecurityEvents ────────────────────────────────────────────────────
  // The current user's audit trail — sign-ins, revocations, replay detections

  const getSecurityEvents = async (limit?: number) => {
    const session = await requireAuth()
    return kavach.getSecurityEvents(session.userId, limit)
  }

  return {
    getSession,
    getUser,
    requireAuth,
    signOut,
    updatePassword,
    getLinkedAccounts,
    unlinkAccount,
    getSessions,
    revokeSession,
    getSecurityEvents,
  }
}
