"use client"
// components/auth/reset-password-form.tsx

import { useEffect, useState, type FormEvent } from "react"
import { cn } from "@/lib/utils"
import { csrfHeaders } from "@/lib/auth/csrf-client"
import { PasswordInput } from "./password-input"

type ResetPasswordFormProps = {
  token: string
  signInUrl?: string
  className?: string
}

const validatePassword = (password: string): string | null => {
  if (password.length < 8) return "Password must be at least 8 characters"
  if (!/[A-Z]/.test(password)) return "Password must contain an uppercase letter"
  if (!/[0-9]/.test(password)) return "Password must contain a number"
  return null
}

export function ResetPasswordForm({
  token,
  signInUrl = "/sign-in",
  className,
}: ResetPasswordFormProps) {
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [isLoading, setIsLoading] = useState(false)

  // reset-password requires the CSRF cookie — make sure it's bootstrapped
  // even if the user lands here before the AuthProvider has fetched.
  useEffect(() => {
    fetch("/api/auth/session", { credentials: "include" }).catch(() => {})
  }, [])

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)

    const pwError = validatePassword(password)
    if (pwError) {
      setError(pwError)
      return
    }
    if (password !== confirm) {
      setError("Passwords do not match")
      return
    }

    setIsLoading(true)

    try {
      const res = await fetch("/api/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        credentials: "include",
        body: JSON.stringify({ token, password }),
      })

      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setError(data.error ?? "Reset failed — the link may have expired")
        return
      }

      setDone(true)
    } catch {
      setError("Network error")
    } finally {
      setIsLoading(false)
    }
  }

  if (!token) {
    return (
      <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
        <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">Invalid reset link</h2>
        <p className="text-[0.85rem] text-(--kv-muted)">
          This link is missing its token. Request a new password reset email.
        </p>
      </div>
    )
  }

  if (done) {
    return (
      <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
        <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">Password updated</h2>
        <p className="text-[0.85rem] text-(--kv-muted)">
          Your password has been reset and all sessions signed out.{" "}
          <a href={signInUrl} className="text-(--kv-accent) no-underline font-[550] hover:underline hover:underline-offset-2">Sign in</a> with your new password.
        </p>
      </div>
    )
  }

  return (
    <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
      <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">Choose a new password</h2>

      <form onSubmit={handleSubmit} className="flex flex-col gap-[0.85rem]">
        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-reset-password" className="text-[0.8rem] font-medium text-(--kv-muted)">New password</label>
          <PasswordInput
            id="kavach-reset-password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            placeholder="••••••••"
            required
            autoComplete="new-password"
            disabled={isLoading}
          />
        </div>

        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-reset-confirm" className="text-[0.8rem] font-medium text-(--kv-muted)">Confirm password</label>
          <PasswordInput
            id="kavach-reset-confirm"
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            placeholder="••••••••"
            required
            autoComplete="new-password"
            disabled={isLoading}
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
          {isLoading ? "Updating…" : "Update password"}
        </button>
      </form>
    </div>
  )
}
