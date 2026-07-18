"use client"
// components/auth/forgot-password-form.tsx

import { useState, type FormEvent } from "react"
import { cn } from "@/lib/utils"
import { csrfHeaders } from "@/lib/auth/csrf-client"

type ForgotPasswordFormProps = {
  signInUrl?: string
  // Overrides signInUrl's link/label — for contexts where "sign in" doesn't
  // make sense, e.g. reached from an already-authenticated account page
  backUrl?: string
  backLabel?: string
  className?: string
}

export function ForgotPasswordForm({ signInUrl, backUrl, backLabel, className }: ForgotPasswordFormProps) {
  const linkUrl = backUrl ?? signInUrl
  const linkLabel = backLabel ?? "Back to sign in"
  const [email, setEmail] = useState("")
  const [submitted, setSubmitted] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [isLoading, setIsLoading] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    setIsLoading(true)

    try {
      const res = await fetch("/api/auth/send-password-reset", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        credentials: "include",
        body: JSON.stringify({ email }),
      })

      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setError(data.error ?? "Something went wrong")
        return
      }

      setSubmitted(true)
    } catch {
      setError("Network error")
    } finally {
      setIsLoading(false)
    }
  }

  // Always show the same confirmation — never reveal whether the email exists
  if (submitted) {
    return (
      <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
        <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">Check your email</h2>
        <p className="text-[0.85rem] text-(--kv-muted)">
          If an account exists for {email}, we&apos;ve sent a password reset
          link. It expires in 1 hour.
        </p>
        {linkUrl && (
          <p className="text-[0.85rem] text-(--kv-muted)">
            <a href={linkUrl} className="text-(--kv-accent) no-underline font-[550] hover:underline hover:underline-offset-2">{linkLabel}</a>
          </p>
        )}
      </div>
    )
  }

  return (
    <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
      <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">Reset your password</h2>

      <form onSubmit={handleSubmit} className="flex flex-col gap-[0.85rem]">
        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-forgot-email" className="text-[0.8rem] font-medium text-(--kv-muted)">Email</label>
          <input
            id="kavach-forgot-email"
            type="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder="you@example.com"
            required
            autoComplete="email"
            disabled={isLoading}
            className="w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none"
          />
        </div>

        {error && (
          <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">
            {error}
          </p>
        )}

        <button
          type="submit"
          disabled={isLoading}
          className="mt-[0.15rem] cursor-pointer rounded-(--kv-radius-sm) border-0 bg-(--kv-accent) px-4 py-[0.62rem] text-[0.9rem] font-semibold text-(--kv-accent-fg) transition-opacity hover:enabled:opacity-90 disabled:cursor-default disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2"
        >
          {isLoading ? "Sending…" : "Send reset link"}
        </button>
      </form>

      {linkUrl && (
        <p className="text-[0.85rem] text-(--kv-muted)">
          Remembered it? <a href={linkUrl} className="text-(--kv-accent) no-underline font-[550] hover:underline hover:underline-offset-2">{linkLabel}</a>
        </p>
      )}
    </div>
  )
}
