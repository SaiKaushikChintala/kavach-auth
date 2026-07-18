"use client"
// components/auth/protected-route.tsx

import type { ReactNode } from "react"
import { useSession } from "./auth-provider"

type ProtectedRouteProps = {
  children: ReactNode
  fallback?: ReactNode
  redirectTo?: string
}

export function ProtectedRoute({
  children,
  fallback = null,
  redirectTo,
}: ProtectedRouteProps) {
  const { status } = useSession()

  if (status === "loading") return null

  if (status === "unauthenticated") {
    if (redirectTo && typeof window !== "undefined") {
      window.location.assign(redirectTo)
    }
    return <>{fallback}</>
  }

  return <>{children}</>
}
