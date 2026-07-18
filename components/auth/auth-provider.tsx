"use client"
// components/auth/auth-provider.tsx
// AuthProvider + hooks + signIn/signOut — the client-side auth runtime
// No server imports — this is a client boundary

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react"

import { csrfHeaders } from "@/lib/auth/csrf-client"

// ─── Types ────────────────────────────────────────────────────────────────────

type SessionData = {
  userId: string
  sessionId: string
} | null

type UserData = {
  id: string
  email: string
  emailVerified: boolean
  name: string | null
  image: string | null
  createdAt: string
  // true when the account has a password to re-verify on destructive actions
  hasPassword: boolean
} | null

type AuthContextValue = {
  session: SessionData
  user: UserData
  status: "loading" | "authenticated" | "unauthenticated"
  refresh: () => Promise<void>
}


// ─── Context ──────────────────────────────────────────────────────────────────

const AuthContext = createContext<AuthContextValue>({
  session: null,
  user: null,
  status: "loading",
  refresh: async () => {},
})

// ─── AuthProvider ─────────────────────────────────────────────────────────────

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<SessionData>(null)
  const [user, setUser] = useState<UserData>(null)
  const [status, setStatus] = useState<"loading" | "authenticated" | "unauthenticated">("loading")
  const isFetching = useRef(false)

  const fetchSession = useCallback(async () => {
    if (isFetching.current) return
    isFetching.current = true

    const getSessionOnce = async () => {
      const res = await fetch("/api/auth/session", { credentials: "include" })
      if (!res.ok) throw new Error("Failed to fetch session")
      return res.json()
    }

    try {
      let data = await getSessionOnce()

      // JWT expired but refresh token may still be valid — try a silent refresh
      // once, then re-check the session. Keeps users logged in seamlessly.
      if (!data.session) {
        // Single-flight across tabs: several tabs waking together would each
        // POST /refresh with the same token. The server has a reuse-grace
        // window for that race, but serializing here means the losers usually
        // find a fresh cookie already set and skip the round-trip entirely.
        // Web Locks is origin-scoped and shared across tabs; fall back to a
        // plain refresh where it's unavailable.
        const doRefresh = () =>
          fetch("/api/auth/refresh", { method: "POST", credentials: "include" })

        const refreshed =
          typeof navigator !== "undefined" && "locks" in navigator
            ? await navigator.locks.request("kavach-refresh", doRefresh)
            : await doRefresh()

        if (refreshed.ok) data = await getSessionOnce()
      }

      if (data.session) {
        setSession(data.session)
        setUser(data.user ?? null)
        setStatus("authenticated")
      } else {
        setSession(null)
        setUser(null)
        setStatus("unauthenticated")
      }
    } catch {
      setSession(null)
      setUser(null)
      setStatus("unauthenticated")
    } finally {
      isFetching.current = false
    }
  }, [])

  useEffect(() => {
    // Bootstraps the session from the httpOnly cookie on mount — there is no
    // server-rendered value to synchronize with in this client boundary, and
    // `fetchSession` is shared with the visibility listener below and exposed
    // as `refresh()` to consumers, so it can't be inlined into the effect body.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchSession()

    // Re-fetch when tab regains focus — catches expired sessions
    const handleVisibility = () => {
      if (document.visibilityState === "visible") fetchSession()
    }

    document.addEventListener("visibilitychange", handleVisibility)
    return () => document.removeEventListener("visibilitychange", handleVisibility)
  }, [fetchSession])

  return (
    <AuthContext.Provider value={{ session, user, status, refresh: fetchSession }}>
      {children}
    </AuthContext.Provider>
  )
}

// ─── Hooks ────────────────────────────────────────────────────────────────────

export const useSession = () => {
  const { session, status, refresh } = useContext(AuthContext)
  return { session, status, refresh }
}

export const useUser = () => {
  const { user, status } = useContext(AuthContext)
  return { user, status }
}

// ─── signIn ───────────────────────────────────────────────────────────────────

export const signIn = async (
  provider: string,
  credentials?: { email: string; password: string }
): Promise<{ ok: boolean; error?: string }> => {
  // OAuth — redirect to the initiation endpoint
  if (provider !== "password" && !credentials) {
    window.location.assign(`/api/auth/oauth/${provider}`)
    return { ok: true }
  }

  // Password
  try {
    const res = await fetch("/api/auth/signin", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...csrfHeaders() },
      credentials: "include",
      body: JSON.stringify(credentials),
    })

    const data = await res.json()
    if (!res.ok) return { ok: false, error: data.error ?? "Sign in failed" }
    return { ok: true }
  } catch {
    return { ok: false, error: "Network error" }
  }
}

// ─── signOut ──────────────────────────────────────────────────────────────────

export const signOut = async (): Promise<void> => {
  await fetch("/api/auth/signout", {
    method: "POST",
    headers: csrfHeaders(),
    credentials: "include",
  })
  window.location.assign("/")
}

// ─── Connected Accounts ─────────────────────────────────────────────────────────

export type ConnectedAccount = { provider: string; createdAt: string }

// The list of OAuth providers currently linked to the signed-in user.
export const getConnectedAccounts = async (): Promise<ConnectedAccount[]> => {
  const res = await fetch("/api/auth/accounts", { credentials: "include" })
  if (!res.ok) throw new Error("Failed to load connected accounts")
  const data = await res.json()
  return data.accounts ?? []
}

// Start the "Connect account" flow — a full-page OAuth redirect that attaches
// the provider to the current session (intent=link), regardless of email.
export const connectAccount = (provider: string): void => {
  window.location.assign(`/api/auth/oauth/${provider}?intent=link`)
}

// Unlink a provider. No re-auth prompt — refused server-side only if it
// would leave the account with no way to sign in.
export const unlinkAccount = async (
  provider: string
): Promise<{ ok: boolean; error?: string }> => {
  try {
    const res = await fetch(`/api/auth/accounts/${provider}`, {
      method: "DELETE",
      headers: csrfHeaders(),
      credentials: "include",
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) return { ok: false, error: data.error ?? "Failed to disconnect" }
    return { ok: true }
  } catch {
    return { ok: false, error: "Network error" }
  }
}
