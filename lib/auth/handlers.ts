// lib/auth/handlers.ts
// Mounts as app/api/auth/[...kavach]/route.ts
// Routes all kavach requests through a single catch-all

import { KavachInstance } from "./config"
import { generatePKCE, generateState, getStoredVerifier, getStoredIntent, storeOAuthCookies, validateState, clearOAuthCookies, OAuthIntent } from "./pkce"
import { validateCsrfToken, verifyOrigin, generateCsrfToken, setCsrfCookie } from "./csrf"
import { verifyJWT } from "./jwt"
import { setAuthCookies, clearAuthCookies, setDeviceCookie, getCookies } from "./cookies"
import { getJWKS } from "./jwt"
import { toErrorResponse, AccountExistsError, NoAccountError } from "./errors"
import { enforceRateLimit } from "./rate-limit"

// ─── Helpers ──────────────────────────────────────────────────────────────────

const getMeta = (request: Request) => {
  const cookies = getCookies(request)

  // Edge geo headers — free on Vercel; other hosts can inject the same ones.
  // Purely cosmetic ("Hyderabad, IN" in the devices list), null when absent.
  // decodeURIComponent throws on malformed input, and off-Vercel these headers
  // are client-spoofable — never let a junk header 500 an auth request.
  const city = request.headers.get("x-vercel-ip-city")
  const country = request.headers.get("x-vercel-ip-country")
  let location: string | null = country ?? null
  if (city) {
    try {
      location = `${decodeURIComponent(city)}${country ? `, ${country}` : ""}`
    } catch {
      // keep the country-only (or null) fallback
    }
  }

  return {
    userAgent: request.headers.get("user-agent"),
    ipAddress:
      request.headers.get("x-forwarded-for")?.split(",")[0].trim() ??
      request.headers.get("x-real-ip") ??
      null,
    location,
    // reuse the browser profile's existing device id, or mint a new one
    deviceId: cookies["kavach-device-id"] ?? crypto.randomUUID(),
  }
}

const getBaseUrl = (request: Request): string => {
  const url = new URL(request.url)
  return `${url.protocol}//${url.host}`
}

// Fix for immutable Response.redirect — build a mutable 302 manually
const redirect = (location: string): Response =>
  new Response(null, { status: 302, headers: { Location: location } })

// ─── Session ──────────────────────────────────────────────────────────────────
// Also the CSRF bootstrap point — AuthProvider calls this first on page load,
// so we set the kavach-csrf cookie here if the client doesn't have one yet

const handleGetSession = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]

  let body: object = { session: null }

  if (accessToken) {
    try {
      const payload = await verifyJWT(accessToken)
      const user = await kavach.config.adapter.getUserById(payload.sub)
      // hasPassword lets the client decide whether to prompt for the current
      // password on destructive actions (unlink, delete, email change) — an
      // OAuth-only account has none to re-verify against.
      const hasPassword = user
        ? !!(await kavach.config.adapter.findPassword(payload.sub))
        : false
      body = {
        session: { userId: payload.sub, sessionId: payload.jti },
        user: user ? { ...user, hasPassword } : null,
      }
    } catch {
      body = { session: null }
    }
  }

  const response = Response.json(body)

  // bootstrap CSRF — set the readable cookie the client echoes back as a header
  if (!cookies["kavach-csrf"]) {
    setCsrfCookie(response, generateCsrfToken())
  }

  return response
}

// ─── Sign In (password) ───────────────────────────────────────────────────────

const handleSignIn = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  validateCsrfToken(request)

  const body = await request.json()
  const meta = getMeta(request)
  // Throttle BEFORE the Argon2 verify — a flood is rejected by a cheap counter,
  // never by a 64 MB hash. No-op unless config.rateLimit is set.
  await enforceRateLimit(kavach.config, "signin", { ip: meta.ipAddress, email: body.email })
  const { accessToken, refreshToken, maxAge } = await kavach.signIn(
    { email: body.email, password: body.password },
    meta
  )

  const response = Response.json({ ok: true })
  setAuthCookies(response, accessToken, refreshToken, maxAge)
  setDeviceCookie(response, meta.deviceId)
  return response
}

// ─── Sign Up (password) ───────────────────────────────────────────────────────

const handleSignUp = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  validateCsrfToken(request)

  const body = await request.json()
  const meta = getMeta(request)
  await enforceRateLimit(kavach.config, "signup", { ip: meta.ipAddress, email: body.email })
  const { accessToken, refreshToken, maxAge } = await kavach.signUp(
    { email: body.email, password: body.password, name: body.name },
    meta
  )

  const response = Response.json({ ok: true })
  setAuthCookies(response, accessToken, refreshToken, maxAge)
  setDeviceCookie(response, meta.deviceId)
  return response
}

// ─── Sign Out ─────────────────────────────────────────────────────────────────

const handleSignOut = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  validateCsrfToken(request)

  const cookies = getCookies(request)
  const refreshToken = cookies["kavach-refresh-token"]

  if (refreshToken) await kavach.signOut(refreshToken)

  const response = Response.json({ ok: true })
  clearAuthCookies(response)
  return response
}

// ─── Refresh ──────────────────────────────────────────────────────────────────

const handleRefresh = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  const cookies = getCookies(request)
  const refreshToken = cookies["kavach-refresh-token"]

  if (!refreshToken) {
    return Response.json({ error: "No refresh token" }, { status: 401 })
  }

  const meta = getMeta(request)

  // A dead refresh token (signed out elsewhere, expired, replayed) is an
  // expected condition, not a server fault — clear the cookies so the client
  // stops retrying instead of hammering this endpoint until cookie expiry.
  let result: Awaited<ReturnType<KavachInstance["refreshSession"]>>
  try {
    result = await kavach.refreshSession(refreshToken, meta)
  } catch (err) {
    const response = toErrorResponse(err)
    clearAuthCookies(response)
    return response
  }
  const { accessToken, refreshToken: newRefreshToken, maxAge, fingerprintChanged, session } = result

  // The refresh came from a different device/network fingerprint than the
  // sign-in. We don't hard-block (IPs change legitimately on mobile/VPN), but
  // surface it as a security signal — wire alerting or step-up auth in here.
  if (fingerprintChanged) {
    console.warn(
      `[kavach] refresh with changed fingerprint — user ${session.userId}, session ${session.id}`
    )
  }

  const response = Response.json({ ok: true })
  setAuthCookies(response, accessToken, newRefreshToken, maxAge)
  setDeviceCookie(response, meta.deviceId)
  return response
}

// ─── OAuth Initiate ───────────────────────────────────────────────────────────

const handleOAuthInitiate = async (
  request: Request,
  kavach: KavachInstance,
  providerName: string
): Promise<Response> => {
  const provider = kavach.getOAuthProvider(providerName)
  if (!provider) return Response.json({ error: "Unknown provider" }, { status: 404 })

  const url = new URL(request.url)
  const rawIntent = url.searchParams.get("intent")
  const intent: OAuthIntent =
    rawIntent === "signup" ? "signup" : rawIntent === "link" ? "link" : "signin"

  // Connecting a provider requires being signed in already.
  if (intent === "link") {
    const cookies = getCookies(request)
    const accessToken = cookies["kavach-access-token"]
    if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })
    try {
      await verifyJWT(accessToken)
    } catch {
      return Response.json({ error: "Unauthorized" }, { status: 401 })
    }
  }

  const state = generateState()
  const { verifier, challenge } = await generatePKCE()

  const baseUrl = getBaseUrl(request)
  const redirectUri = `${baseUrl}/api/auth/callback/${providerName}`
  const authUrl = await provider.getAuthorizationUrl(redirectUri, state, challenge)

  const response = redirect(authUrl)
  storeOAuthCookies(response, state, verifier, providerName, intent)
  return response
}

// ─── OAuth Callback ───────────────────────────────────────────────────────────

const handleOAuthCallback = async (
  request: Request,
  kavach: KavachInstance,
  providerName: string
): Promise<Response> => {
  let code: string | null
  let state: string | null

  if (request.method === "POST") {
    // Apple uses response_mode=form_post — code and state arrive in the form body
    const form = await request.formData()
    code = form.get("code") as string | null
    state = form.get("state") as string | null
  } else {
    // everyone else — query params on a GET
    const url = new URL(request.url)
    code = url.searchParams.get("code")
    state = url.searchParams.get("state")
  }

  if (!code || !state) {
    return Response.json({ error: "Missing code or state" }, { status: 400 })
  }

  // Expired/missing state or verifier cookies (10-min window — e.g. the user
  // sat on the consent screen, or an old callback was replayed) is an
  // expected dead end: send them back to sign in, not to a raw error page.
  let codeVerifier: string
  try {
    validateState(request, state)
    codeVerifier = getStoredVerifier(request)
  } catch {
    const signIn = kavach.config.pages?.signIn ?? "/sign-in"
    const response = redirect(`${getBaseUrl(request)}${signIn}?error=oauth_expired`)
    clearOAuthCookies(response)
    return response
  }
  const intent = getStoredIntent(request)

  const provider = kavach.getOAuthProvider(providerName)
  if (!provider) return Response.json({ error: "Unknown provider" }, { status: 404 })

  const baseUrl = getBaseUrl(request)
  const redirectUri = `${baseUrl}/api/auth/callback/${providerName}`

  // ─── Connect flow — attach this provider to the signed-in user ────────────
  if (intent === "link") {
    const accountPage = kavach.config.pages?.account ?? "/account"
    const cookies = getCookies(request)
    const accessToken = cookies["kavach-access-token"]
    let userId: string | null = null
    if (accessToken) {
      try {
        userId = (await verifyJWT(accessToken)).sub
      } catch {
        userId = null
      }
    }
    // session expired mid-flow — bounce to sign in
    if (!userId) {
      const signIn = kavach.config.pages?.signIn ?? "/sign-in"
      const response = redirect(`${baseUrl}${signIn}`)
      clearOAuthCookies(response)
      return response
    }
    try {
      const { provider: linked } = await kavach.oauthLink(
        provider, code, redirectUri, codeVerifier, userId
      )
      const response = redirect(`${baseUrl}${accountPage}?linked=${linked}`)
      clearOAuthCookies(response)
      return response
    } catch (err) {
      const reason = err instanceof AccountExistsError ? "already_linked" : "link_failed"
      if (reason === "link_failed") console.error("[kavach] OAuth link failed:", err)
      const response = redirect(`${baseUrl}${accountPage}?error=${reason}`)
      clearOAuthCookies(response)
      return response
    }
  }

  const meta = getMeta(request)

  // guard failures from the intent mismatch land here — redirect to the
  // appropriate page with an error param instead of a raw JSON error page
  let result: Awaited<ReturnType<KavachInstance["oauthCallback"]>>
  try {
    result = await kavach.oauthCallback(provider, code, redirectUri, codeVerifier, meta, intent)
  } catch (err) {
    // signed up but the identity already has an account — send them to sign in
    if (err instanceof AccountExistsError) {
      const signIn = kavach.config.pages?.signIn ?? "/sign-in"
      const response = redirect(`${baseUrl}${signIn}?error=account_exists`)
      clearOAuthCookies(response)
      return response
    }
    // signed in but no account exists yet — send them to sign up
    if (err instanceof NoAccountError) {
      const signUp = kavach.config.pages?.signUp ?? "/sign-up"
      const response = redirect(`${baseUrl}${signUp}?error=no_account`)
      clearOAuthCookies(response)
      return response
    }
    // Anything else (token exchange failed, provider returned no email, a
    // network blip) — this is a browser navigation, so redirect to sign-in
    // with a generic message rather than dumping raw JSON (which could leak
    // the provider's error text) into the user's page.
    console.error("[kavach] OAuth callback failed:", err)
    const signIn = kavach.config.pages?.signIn ?? "/sign-in"
    const response = redirect(`${baseUrl}${signIn}?error=oauth_failed`)
    clearOAuthCookies(response)
    return response
  }
  const { accessToken, refreshToken, maxAge } = result

  const afterSignIn = kavach.config.pages?.afterSignIn ?? "/"
  const response = redirect(`${baseUrl}${afterSignIn}`)
  setAuthCookies(response, accessToken, refreshToken, maxAge)
  setDeviceCookie(response, meta.deviceId)
  clearOAuthCookies(response)
  return response
}

// ─── JWKS ─────────────────────────────────────────────────────────────────────

const handleJWKS = async (): Promise<Response> => {
  const jwks = await getJWKS()
  return Response.json(jwks, {
    headers: { "Cache-Control": "public, max-age=3600" }
  })
}

// ─── Sessions List / Delete All ───────────────────────────────────────────────

const handleSessions = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })

  const payload = await verifyJWT(accessToken)

  if (request.method === "GET") {
    const sessions = await kavach.getSessions(payload.sub)
    // never expose the raw refresh token, its family id, or the fingerprint
    // over the wire — a compromised client script could otherwise exfiltrate
    // every active session's credential. Only return display-safe fields.
    const safe = sessions.map(s => ({
      id: s.id,
      userAgent: s.userAgent,
      ipAddress: s.ipAddress,
      location: s.location,
      lastUsedAt: s.lastUsedAt,
      expiresAt: s.expiresAt,
      createdAt: s.createdAt,
    }))
    return Response.json({ sessions: safe })
  }

  if (request.method === "DELETE") {
    validateCsrfToken(request)
    await kavach.revokeAllSessions(payload.sub)
    const response = Response.json({ ok: true })
    clearAuthCookies(response)
    return response
  }

  return Response.json({ error: "Method not allowed" }, { status: 405 })
}

// ─── Session by ID ────────────────────────────────────────────────────────────

const handleSessionById = async (
  request: Request,
  kavach: KavachInstance,
  sessionId: string
): Promise<Response> => {
  if (request.method !== "DELETE") {
    return Response.json({ error: "Method not allowed" }, { status: 405 })
  }

  validateCsrfToken(request)

  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })

  const payload = await verifyJWT(accessToken)
  await kavach.revokeSession(sessionId, payload.sub)

  return Response.json({ ok: true })
}

// ─── Connected Accounts (list) ─────────────────────────────────────────────────

const handleAccounts = async (request: Request, kavach: KavachInstance): Promise<Response> => {
  if (request.method !== "GET") {
    return Response.json({ error: "Method not allowed" }, { status: 405 })
  }
  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })

  const payload = await verifyJWT(accessToken)
  const accounts = await kavach.getLinkedAccounts(payload.sub)
  // display-safe fields only
  const safe = accounts.map(a => ({ provider: a.provider, createdAt: a.createdAt }))
  return Response.json({ accounts: safe })
}

// ─── Connected Account by provider (unlink) ────────────────────────────────────

const handleAccountByProvider = async (
  request: Request,
  kavach: KavachInstance,
  provider: string
): Promise<Response> => {
  if (request.method !== "DELETE") {
    return Response.json({ error: "Method not allowed" }, { status: 405 })
  }
  validateCsrfToken(request)

  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })
  const payload = await verifyJWT(accessToken)

  // Throws LastAuthMethodError if this is the only remaining way to sign in.
  await kavach.unlinkAccount(payload.sub, provider as never)

  return Response.json({ ok: true })
}

// ─── Send Verification ────────────────────────────────────────────────────────

const handleSendVerificationRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  validateCsrfToken(request)
  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })

  const payload = await verifyJWT(accessToken)
  await enforceRateLimit(kavach.config, "email", { ip: getMeta(request).ipAddress })
  await kavach.sendVerification(payload.sub)
  return Response.json({ ok: true })
}

// ─── Verify Email ─────────────────────────────────────────────────────────────

const handleVerifyEmailRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  // This is a GET so the emailed link verifies on click. Email link-scanners
  // that pre-fetch the URL can therefore consume the token — harmless here (it
  // just verifies the user's own address, which is the goal). Switch to a
  // POST-confirm page if your recipients' scanners cause premature "used" errors.
  const url = new URL(request.url)
  const token = url.searchParams.get("token")
  if (!token) return Response.json({ error: "Missing token" }, { status: 400 })

  await kavach.verifyEmail(token)

  const baseUrl = getBaseUrl(request)
  const afterSignIn = kavach.config.pages?.afterSignIn ?? "/"
  return redirect(`${baseUrl}${afterSignIn}?verified=true`)
}

// ─── Send Password Reset ──────────────────────────────────────────────────────

const handleSendPasswordResetRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  const body = await request.json()
  if (!body.email) return Response.json({ error: "Email required" }, { status: 400 })

  // per-IP cap on top of the per-user 60s cooldown inside sendPasswordReset
  await enforceRateLimit(kavach.config, "email", { ip: getMeta(request).ipAddress, email: body.email })

  // always returns ok — never reveals if email exists
  await kavach.sendPasswordReset(body.email)
  return Response.json({ ok: true })
}

// ─── Reset Password ───────────────────────────────────────────────────────────

const handleResetPasswordRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  validateCsrfToken(request)

  const body = await request.json()
  if (!body.token || !body.password) {
    return Response.json({ error: "Token and password required" }, { status: 400 })
  }

  await kavach.resetPassword(body.token, body.password)

  const response = Response.json({ ok: true })
  clearAuthCookies(response)  // all sessions revoked — clear cookies too
  return response
}

// ─── Update Password (authenticated) ──────────────────────────────────────────

const handleUpdatePasswordRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  validateCsrfToken(request)

  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })
  const payload = await verifyJWT(accessToken)

  const body = await request.json()
  if (!body.currentPassword || !body.newPassword) {
    return Response.json({ error: "Current and new password required" }, { status: 400 })
  }

  await kavach.updatePassword(payload.sub, body.currentPassword, body.newPassword)

  const response = Response.json({ ok: true })
  clearAuthCookies(response)  // updatePassword revokes all sessions — clear cookies too
  return response
}

// ─── Update Profile (authenticated) ───────────────────────────────────────────

const handleUpdateProfileRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  validateCsrfToken(request)

  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })
  const payload = await verifyJWT(accessToken)

  const body = await request.json()
  if (!body.name || typeof body.name !== "string") {
    return Response.json({ error: "Name required" }, { status: 400 })
  }

  const user = await kavach.updateProfile(payload.sub, { name: body.name })
  return Response.json({ user })
}

// ─── Delete Account (authenticated) ───────────────────────────────────────────

const handleDeleteAccountRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  validateCsrfToken(request)

  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })
  const payload = await verifyJWT(accessToken)

  // re-auth: accounts with a password must present it fresh (401 otherwise);
  // OAuth-only accounts have no credential to re-present and pass through
  const body = await request.json().catch(() => ({}))
  await kavach.deleteAccount(payload.sub, body.password)

  const response = Response.json({ ok: true })
  clearAuthCookies(response)
  return response
}

// ─── Email Change ─────────────────────────────────────────────────────────────

const handleSendEmailChangeRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  validateCsrfToken(request)

  const cookies = getCookies(request)
  const accessToken = cookies["kavach-access-token"]
  if (!accessToken) return Response.json({ error: "Unauthorized" }, { status: 401 })
  const payload = await verifyJWT(accessToken)

  const body = await request.json()
  if (!body.newEmail || typeof body.newEmail !== "string") {
    return Response.json({ error: "New email required" }, { status: 400 })
  }

  await enforceRateLimit(kavach.config, "email", { ip: getMeta(request).ipAddress, email: body.newEmail })
  await kavach.sendEmailChange(payload.sub, body.newEmail, body.password)
  return Response.json({ ok: true })
}

const handleConfirmEmailChangeRoute = async (
  request: Request,
  kavach: KavachInstance
): Promise<Response> => {
  const url = new URL(request.url)
  const token = url.searchParams.get("token")
  if (!token) return Response.json({ error: "Missing token" }, { status: 400 })

  await kavach.confirmEmailChange(token)

  const baseUrl = getBaseUrl(request)
  const afterSignIn = kavach.config.pages?.afterSignIn ?? "/"
  return redirect(`${baseUrl}${afterSignIn}?email_changed=true`)
}

// ─── Router ───────────────────────────────────────────────────────────────────

export const handlers = (kavach: KavachInstance) => {
  const handle = async (request: Request, params: { kavach: string[] }): Promise<Response> => {
    const [segment, ...rest] = params.kavach

    try {
      // origin check on mutating requests — but not the OAuth callback,
      // since Apple legitimately POSTs to it from appleid.apple.com
      const origins = kavach.config.allowedOrigins ??
        (kavach.config.baseUrl ? [kavach.config.baseUrl] : null)
      if (origins && segment !== "callback") {
        verifyOrigin(request, origins)
      }

      switch (segment) {
        // POST /api/auth/signin
        case "signin":
          if (request.method !== "POST") break
          return await handleSignIn(request, kavach)

        // POST /api/auth/signup
        case "signup":
          if (request.method !== "POST") break
          return await handleSignUp(request, kavach)

        // POST /api/auth/signout
        case "signout":
          if (request.method !== "POST") break
          return await handleSignOut(request, kavach)

        // GET /api/auth/session
        case "session":
          if (request.method !== "GET") break
          return await handleGetSession(request, kavach)

        // POST /api/auth/refresh
        case "refresh":
          if (request.method !== "POST") break
          return await handleRefresh(request, kavach)

        // GET /api/auth/oauth/[provider]
        case "oauth":
          if (request.method !== "GET") break
          return await handleOAuthInitiate(request, kavach, rest[0])

        // GET /api/auth/callback/[provider] — POST for Apple (form_post)
        case "callback":
          if (request.method !== "GET" && request.method !== "POST") break
          return await handleOAuthCallback(request, kavach, rest[0])

        // GET /api/auth/jwks
        case "jwks":
          if (request.method !== "GET") break
          return await handleJWKS()

        // GET|DELETE /api/auth/sessions
        // DELETE /api/auth/sessions/[id]
        case "sessions":
          if (rest.length === 0) return await handleSessions(request, kavach)
          if (rest.length === 1) return await handleSessionById(request, kavach, rest[0])
          break

        // GET /api/auth/accounts — list connected providers
        // DELETE /api/auth/accounts/[provider] — unlink
        case "accounts":
          if (rest.length === 0) return await handleAccounts(request, kavach)
          if (rest.length === 1) return await handleAccountByProvider(request, kavach, rest[0])
          break

        // POST /api/auth/send-verification
        case "send-verification":
          if (request.method !== "POST") break
          return await handleSendVerificationRoute(request, kavach)

        // GET /api/auth/verify-email?token=...
        case "verify-email":
          if (request.method !== "GET") break
          return await handleVerifyEmailRoute(request, kavach)

        // POST /api/auth/send-password-reset
        case "send-password-reset":
          if (request.method !== "POST") break
          return await handleSendPasswordResetRoute(request, kavach)

        // POST /api/auth/reset-password
        case "reset-password":
          if (request.method !== "POST") break
          return await handleResetPasswordRoute(request, kavach)

        // POST /api/auth/send-email-change
        case "send-email-change":
          if (request.method !== "POST") break
          return await handleSendEmailChangeRoute(request, kavach)

        // GET /api/auth/confirm-email-change?token=...
        case "confirm-email-change":
          if (request.method !== "GET") break
          return await handleConfirmEmailChangeRoute(request, kavach)

        // POST /api/auth/update-password
        case "update-password":
          if (request.method !== "POST") break
          return await handleUpdatePasswordRoute(request, kavach)

        // PATCH /api/auth/profile
        case "profile":
          if (request.method !== "PATCH") break
          return await handleUpdateProfileRoute(request, kavach)

        // DELETE /api/auth/account
        case "account":
          if (request.method !== "DELETE") break
          return await handleDeleteAccountRoute(request, kavach)
      }

      return Response.json({ error: "Not found" }, { status: 404 })
    } catch (err) {
      return toErrorResponse(err)
    }
  }

  // Next.js 15+ passes params as a Promise
  return {
    GET: async (request: Request, ctx: { params: Promise<{ kavach: string[] }> }) => handle(request, await ctx.params),
    POST: async (request: Request, ctx: { params: Promise<{ kavach: string[] }> }) => handle(request, await ctx.params),
    PATCH: async (request: Request, ctx: { params: Promise<{ kavach: string[] }> }) => handle(request, await ctx.params),
    DELETE: async (request: Request, ctx: { params: Promise<{ kavach: string[] }> }) => handle(request, await ctx.params),
  }
}
