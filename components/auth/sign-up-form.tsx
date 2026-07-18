"use client"
// components/auth/sign-up-form.tsx

import { useState, type FormEvent } from "react"
import { cn } from "@/lib/utils"
import { csrfHeaders } from "@/lib/auth/csrf-client"
import { ProviderIcon } from "./provider-icons"
import { PasswordInput } from "./password-input"

// ─── Types ────────────────────────────────────────────────────────────────────

type OAuthProvider = "google" | "github" | "facebook" | "apple" | "microsoft" | "linkedin" | (string & {})

type SignUpFormProps = {
  providers?: OAuthProvider[]
  onSuccess?: () => void
  onError?: (error: string) => void
  signInUrl?: string
  // Pre-populate the form-level error — e.g. from a ?error= redirect
  initialError?: string
  // Whether to show the name field — default true
  showName?: boolean
  labels?: {
    title?: string
    namePlaceholder?: string
    emailPlaceholder?: string
    passwordPlaceholder?: string
    confirmPlaceholder?: string
    submitButton?: string
    orDivider?: string
  }
  className?: string
}

// ─── Provider Labels ──────────────────────────────────────────────────────────

const PROVIDER_LABELS: Record<OAuthProvider, string> = {
  google: "Sign up with Google",
  github: "Sign up with GitHub",
  facebook: "Sign up with Facebook",
  apple: "Sign up with Apple",
  microsoft: "Sign up with Microsoft",
  linkedin: "Sign up with LinkedIn",
}

// ─── Password Validation ──────────────────────────────────────────────────────

const validatePassword = (password: string): string | null => {
  if (password.length < 8) return "Password must be at least 8 characters"
  if (!/[A-Z]/.test(password)) return "Password must contain an uppercase letter"
  if (!/[0-9]/.test(password)) return "Password must contain a number"
  return null
}

// ─── Component ────────────────────────────────────────────────────────────────

export function SignUpForm({
  providers = [],
  onSuccess,
  onError,
  signInUrl,
  initialError,
  showName = true,
  labels = {},
  className,
}: SignUpFormProps) {
  const [name, setName] = useState("")
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [error, setError] = useState<string | null>(initialError ?? null)
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})
  const [isLoading, setIsLoading] = useState(false)
  const [oauthLoading, setOauthLoading] = useState<OAuthProvider | null>(null)

  const validate = (): boolean => {
    const errors: Record<string, string> = {}

    if (showName && !name.trim()) errors.name = "Name is required"

    if (!email.trim()) errors.email = "Email is required"
    else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) errors.email = "Invalid email address"

    const passwordError = validatePassword(password)
    if (passwordError) errors.password = passwordError

    if (password !== confirm) errors.confirm = "Passwords do not match"

    setFieldErrors(errors)
    return Object.keys(errors).length === 0
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)

    if (!validate()) return

    setIsLoading(true)

    try {
      const res = await fetch("/api/auth/signup", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...csrfHeaders(),
        },
        credentials: "include",
        body: JSON.stringify({ name: name.trim() || undefined, email, password }),
      })

      const data = await res.json()

      if (!res.ok) {
        const msg = data.error ?? "Sign up failed"
        setError(msg)
        onError?.(msg)
        return
      }

      if (onSuccess) {
        onSuccess()
      } else {
        window.location.reload()
      }
    } catch {
      const msg = "Network error"
      setError(msg)
      onError?.(msg)
    } finally {
      setIsLoading(false)
    }
  }

  const handleOAuth = (provider: OAuthProvider) => {
    setOauthLoading(provider)
    window.location.assign(`/api/auth/oauth/${provider}?intent=signup`)
  }

  const hasProviders = providers.length > 0

  return (
    <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
      <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">
        {labels.title ?? "Create an account"}
      </h2>

      {hasProviders && (
        <div className="flex flex-col gap-[0.55rem]">
          {providers.map(provider => (
            <button
              key={provider}
              type="button"
              onClick={() => handleOAuth(provider)}
              disabled={oauthLoading !== null || isLoading}
              className="flex cursor-pointer items-center justify-center gap-[0.6rem] rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-4 py-[0.62rem] text-sm font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover) focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2"
            >
              <ProviderIcon provider={provider} />
              <span>{oauthLoading === provider ? "Redirecting…" : (PROVIDER_LABELS[provider] ?? `Continue with ${provider.charAt(0).toUpperCase()}${provider.slice(1)}`)}</span>
            </button>
          ))}
        </div>
      )}

      {hasProviders && (
        <div className="flex items-center gap-3 text-[0.72rem] text-(--kv-faint) before:h-px before:flex-1 before:bg-(--kv-border) before:content-[''] after:h-px after:flex-1 after:bg-(--kv-border) after:content-['']">
          <span>{labels.orDivider ?? "or"}</span>
        </div>
      )}

      <form onSubmit={handleSubmit} className="flex flex-col gap-[0.85rem]">

        {showName && (
          <div className="flex flex-col gap-[0.35rem]">
            <label htmlFor="kavach-name" className="text-[0.8rem] font-medium text-(--kv-muted)">Name</label>
            <input
              id="kavach-name"
              type="text"
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder={labels.namePlaceholder ?? "Your name"}
              autoComplete="name"
              disabled={isLoading}
              className={cn("w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none", fieldErrors.name && "border-(--kv-danger)")}
            />
            {fieldErrors.name && (
              <span className="text-[0.78rem] text-(--kv-danger)">{fieldErrors.name}</span>
            )}
          </div>
        )}

        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-email" className="text-[0.8rem] font-medium text-(--kv-muted)">Email</label>
          <input
            id="kavach-email"
            type="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder={labels.emailPlaceholder ?? "you@example.com"}
            required
            autoComplete="email"
            disabled={isLoading}
            className={cn("w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none", fieldErrors.email && "border-(--kv-danger)")}
          />
          {fieldErrors.email && (
            <span className="text-[0.78rem] text-(--kv-danger)">{fieldErrors.email}</span>
          )}
        </div>

        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-password" className="text-[0.8rem] font-medium text-(--kv-muted)">Password</label>
          <PasswordInput
            id="kavach-password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            placeholder={labels.passwordPlaceholder ?? "••••••••"}
            required
            autoComplete="new-password"
            disabled={isLoading}
            invalid={!!fieldErrors.password}
          />
          {fieldErrors.password && (
            <span className="text-[0.78rem] text-(--kv-danger)">{fieldErrors.password}</span>
          )}
        </div>

        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-confirm" className="text-[0.8rem] font-medium text-(--kv-muted)">Confirm password</label>
          <PasswordInput
            id="kavach-confirm"
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            placeholder={labels.confirmPlaceholder ?? "••••••••"}
            required
            autoComplete="new-password"
            disabled={isLoading}
            invalid={!!fieldErrors.confirm}
          />
          {fieldErrors.confirm && (
            <span className="text-[0.78rem] text-(--kv-danger)">{fieldErrors.confirm}</span>
          )}
        </div>

        {error && (
          <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">
            {error}
          </p>
        )}

        <button
          type="submit"
          disabled={isLoading || oauthLoading !== null}
          className="mt-[0.15rem] cursor-pointer rounded-(--kv-radius-sm) border-0 bg-(--kv-accent) px-4 py-[0.62rem] text-[0.9rem] font-semibold text-(--kv-accent-fg) transition-opacity hover:enabled:opacity-90 disabled:cursor-default disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2"
        >
          {isLoading ? "Creating account…" : (labels.submitButton ?? "Create account")}
        </button>
      </form>

      {signInUrl && (
        <p className="text-[0.85rem] text-(--kv-muted)">
          Already have an account?{" "}
          <a href={signInUrl} className="text-(--kv-accent) no-underline font-[550] hover:underline hover:underline-offset-2">Sign in</a>
        </p>
      )}
    </div>
  )
}
