// lib/auth/fingerprint.ts
// Device fingerprint — SHA-256 hash of userAgent + ipAddress
// Stored on session create, compared on every refresh
// Mismatch = the refresh came from a different device/network than the sign-in

// ─── Generate ─────────────────────────────────────────────────────────────────

export const generateFingerprint = async (
  userAgent: string | null,
  ipAddress: string | null
): Promise<string> => {
  // normalize — null becomes empty string so hash is still deterministic
  const raw = `${userAgent ?? ""}::${ipAddress ?? ""}`

  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(raw)
  )

  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, "0")).join("")
}

// ─── Compare ──────────────────────────────────────────────────────────────────
// Returns whether the current request matches the stored fingerprint.
// We can't tell WHAT changed from a hash — only that something did.
// Callers decide the policy: log it, alert the user, or require re-auth.

export const checkFingerprint = async (
  current: { userAgent: string | null; ipAddress: string | null },
  stored: string
): Promise<boolean> => {
  const currentHash = await generateFingerprint(current.userAgent, current.ipAddress)
  return currentHash === stored
}
