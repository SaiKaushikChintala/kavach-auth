// lib/auth/csrf-client.ts
// Client-side counterpart to lib/auth/csrf.ts (which is the server side).
// Reads the double-submit CSRF token that the server bootstraps as a
// JS-readable cookie, and echoes it back as a header on mutating requests.

export const getCsrfToken = (): string | null => {
  if (typeof document === "undefined") return null
  const match = document.cookie.match(/kavach-csrf=([^;]+)/)
  return match?.[1] ?? null
}

export const csrfHeaders = (): HeadersInit => {
  const token = getCsrfToken()
  return token ? { "X-CSRF-Token": token } : {}
}
