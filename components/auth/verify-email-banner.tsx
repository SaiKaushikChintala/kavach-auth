"use client"
// components/auth/verify-email-banner.tsx
// Shown on authenticated pages when the user's email isn't verified yet.

import { useState } from "react"
import { csrfHeaders } from "@/lib/auth/csrf-client"

export function VerifyEmailBanner() {
  const [status, setStatus] = useState<"idle" | "sending" | "sent" | "error">("idle")

  const resend = async () => {
    setStatus("sending")
    try {
      const res = await fetch("/api/auth/send-verification", {
        method: "POST",
        headers: csrfHeaders(),
        credentials: "include",
      })
      setStatus(res.ok ? "sent" : "error")
    } catch {
      setStatus("error")
    }
  }

  return (
    <div className="flex flex-col gap-3 rounded-2xl border border-amber-500/30 bg-amber-500/10 p-4 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <p className="text-sm font-medium">Verify your email</p>
        <p className="text-xs text-(--kv-muted)">
          {status === "sent"
            ? "Verification email sent — check your inbox."
            : status === "error"
              ? "Couldn't send right now. Try again in a minute."
              : "Confirm your email address to secure your account."}
        </p>
      </div>
      <button
        type="button"
        onClick={resend}
        disabled={status === "sending" || status === "sent"}
        className="shrink-0 cursor-pointer rounded-full border border-(--kv-border-strong) px-4 py-2 text-sm font-medium transition-colors hover:bg-(--kv-surface-hover) disabled:opacity-60"
      >
        {status === "sending" ? "Sending…" : status === "sent" ? "Sent" : "Resend email"}
      </button>
    </div>
  )
}
