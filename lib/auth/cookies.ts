// lib/auth/cookies.ts

export const parseCookies = (cookieHeader: string): Record<string, string> =>
  Object.fromEntries(
    cookieHeader
      .split(";")
      .map(c => c.trim().split("="))
      .filter(parts => parts.length >= 2)
      .map(([k, ...v]) => [k.trim(), v.join("=").trim()])
  )

export const getCookies = (request: Request): Record<string, string> =>
  parseCookies(request.headers.get("cookie") ?? "")

export const setAuthCookies = (
  response: Response,
  accessToken: string,
  refreshToken: string,
  maxAge: number
): void => {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : ""

  // httpOnly — JS can never read these
  response.headers.append(
    "Set-Cookie",
    `kavach-access-token=${accessToken}; HttpOnly; Path=/; SameSite=Lax; Max-Age=900${secure}`
  )
  response.headers.append(
    "Set-Cookie",
    `kavach-refresh-token=${refreshToken}; HttpOnly; Path=/api/auth/refresh; SameSite=Lax; Max-Age=${maxAge}${secure}`
  )
}

export const clearAuthCookies = (response: Response): void => {
  response.headers.append(
    "Set-Cookie",
    "kavach-access-token=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
  )
  response.headers.append(
    "Set-Cookie",
    "kavach-refresh-token=; HttpOnly; Path=/api/auth/refresh; SameSite=Lax; Max-Age=0"
  )
}

// Persistent per-browser-profile id — long-lived so the same profile keeps one
// session across sign-ins. Not a secret (just a device tag); httpOnly to stop
// JS tampering. Deliberately NOT cleared on sign-out.
export const setDeviceCookie = (response: Response, deviceId: string): void => {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : ""
  const oneYear = 60 * 60 * 24 * 365
  response.headers.append(
    "Set-Cookie",
    `kavach-device-id=${deviceId}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${oneYear}${secure}`
  )
}
