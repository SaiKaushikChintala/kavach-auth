// lib/auth/middleware.ts
// Edge-compatible — zero Node.js imports
// Fail-closed: if a route isn't in publicRoutes, authentication is required
// Verifies JWT with Web Crypto — no DB hit per request

import { NextRequest, NextResponse } from "next/server"
import { verifyJWT } from "./jwt"

// ─── Config ───────────────────────────────────────────────────────────────────

export type MiddlewareConfig = {
  // Routes anyone can access without being signed in
  publicRoutes?: string[]
  // Where to redirect unauthenticated users — default /login
  signInPage?: string
  // Routes an already-authenticated user shouldn't see — e.g. sign-in, sign-up.
  // Typically a subset of publicRoutes (they must stay public for signed-out visitors).
  authRoutes?: string[]
  // Where to redirect authenticated users away from authRoutes — default /
  afterSignInPage?: string
}

// ─── Route Matching ───────────────────────────────────────────────────────────

// Fail-closed matching: a plain route matches exactly (plus an optional
// trailing slash), `:param` matches exactly one segment, and only an explicit
// `:path*` wildcard opts into matching any depth — so listing /sign-in never
// silently makes /sign-in/anything public too.
//   /account          → /account only
//   /invite/:code     → /invite/abc123, not /invite/abc123/extra
//   /account/:path*   → /account and anything beneath it
const matchesPattern = (pathname: string, pattern: string): boolean => {
  const regex = new RegExp(
    "^" +
    pattern
      .replace(/\//g, "\\/")
      .replace(/\\\/:\w+\*/g, "(\\/.*)?")
      .replace(/:\w+/g, "[^/]+") +
    "\\/?$"
  )
  return regex.test(pathname)
}

// Known static-asset extensions — see the note in the middleware body.
const STATIC_ASSET =
  /\.(?:ico|png|jpe?g|gif|svg|webp|avif|css|js|mjs|map|woff2?|ttf|eot)$/i

const isPublicRoute = (pathname: string, publicRoutes: string[]): boolean => {
  // Always public — kavach's own API routes
  if (pathname.startsWith("/api/auth/")) return true
  return publicRoutes.some(route => matchesPattern(pathname, route))
}

// ─── Middleware ───────────────────────────────────────────────────────────────

export const authMiddleware = (config: MiddlewareConfig = {}) => {
  const {
    publicRoutes = [],
    signInPage = "/sign-in",
    authRoutes = [],
    afterSignInPage = "/",
  } = config

  return async (request: NextRequest): Promise<NextResponse> => {
    const { pathname } = request.nextUrl

    // Static files + Next.js internals — always allow. Match a known set of
    // asset extensions rather than any path containing a "." — the latter would
    // let a protected route like /account/report.2024 slip past auth in this
    // otherwise fail-closed design.
    if (
      pathname.startsWith("/_next/") ||
      STATIC_ASSET.test(pathname)
    ) {
      return NextResponse.next()
    }

    // Verify JWT from the access token cookie — needed both to gate protected
    // routes and to redirect signed-in users away from authRoutes below.
    // Browsers can accumulate stale duplicates of the same cookie name under
    // different paths (e.g. from earlier dev sessions); which duplicate a
    // parser picks is unspecified, so try EVERY candidate — one stale twin
    // must never lock a valid session out.
    let payload = null
    for (const candidate of request.cookies.getAll("kavach-access-token")) {
      try {
        payload = await verifyJWT(candidate.value)
        break
      } catch {
        // expired or invalid — try the next candidate; the client will
        // attempt refresh via /api/auth/refresh if none verify
        payload = null
      }
    }

    // Already signed in — bounce away from sign-in/sign-up-style routes
    if (payload && authRoutes.some(route => matchesPattern(pathname, route))) {
      const url = request.nextUrl.clone()
      url.pathname = afterSignInPage
      url.search = ""
      return NextResponse.redirect(url)
    }

    // Public routes — allow through
    if (isPublicRoute(pathname, publicRoutes)) {
      return NextResponse.next()
    }

    // No valid session — redirect to sign in
    if (!payload) {
      const url = request.nextUrl.clone()
      url.pathname = signInPage
      url.searchParams.set("callbackUrl", pathname)
      return NextResponse.redirect(url)
    }

    // Authenticated — allow through. Server Components / Route Handlers read the
    // identity from the verified JWT via createServerHelpers()/getSession(),
    // never from a request header (which a client could spoof).
    return NextResponse.next()
  }
}
