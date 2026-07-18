"use client"
// components/auth/sign-in-form.tsx

import { useState, type FormEvent } from "react"
import { cn } from "@/lib/utils"
import { signIn } from "./auth-provider"
import { ProviderIcon } from "./provider-icons"
import { PasswordInput } from "./password-input"

// ─── Types ────────────────────────────────────────────────────────────────────

type OAuthProvider = "google" | "github" | "facebook" | "apple" | "microsoft" | "linkedin" | (string & {})

type SignInFormProps = {
  // Which OAuth providers to show buttons for — omit to show none
  providers?: OAuthProvider[]
  // Where to redirect after successful sign in — default is page reload
  onSuccess?: () => void
  // Override the default error handler
  onError?: (error: string) => void
  // Show sign up link
  signUpUrl?: string
  // Show a "Forgot password?" link
  forgotPasswordUrl?: string
  // Pre-populate the form-level error — e.g. from a ?error= redirect
  initialError?: string
  // Override labels
  labels?: {
    title?: string
    emailPlaceholder?: string
    passwordPlaceholder?: string
    submitButton?: string
    orDivider?: string
  }
  className?: string
}

// ─── Provider Labels ──────────────────────────────────────────────────────────

const PROVIDER_LABELS: Record<OAuthProvider, string> = {
  google: "Continue with Google",
  github: "Continue with GitHub",
  facebook: "Continue with Facebook",
  apple: "Continue with Apple",
  microsoft: "Continue with Microsoft",
  linkedin: "Continue with LinkedIn",
}

// ─── Component ────────────────────────────────────────────────────────────────

export function SignInForm({
  providers = [],
  onSuccess,
  onError,
  signUpUrl,
  forgotPasswordUrl,
  initialError,
  labels = {},
  className,
}: SignInFormProps) {
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(initialError ?? null)
  const [isLoading, setIsLoading] = useState(false)
  const [oauthLoading, setOauthLoading] = useState<OAuthProvider | null>(null)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    setIsLoading(true)

    const result = await signIn("password", { email, password })

    if (!result.ok) {
      const msg = result.error ?? "Sign in failed"
      setError(msg)
      onError?.(msg)
      setIsLoading(false)
      return
    }

    if (onSuccess) {
      onSuccess()
    } else {
      window.location.reload()
    }
  }

  const handleOAuth = (provider: OAuthProvider) => {
    setOauthLoading(provider)
    window.location.assign(`/api/auth/oauth/${provider}?intent=signin`)
  }

  const hasProviders = providers.length > 0

  return (
    <div className={cn("flex w-full max-w-92 flex-col gap-[1.15rem] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-[1.85rem] shadow-(--kv-shadow)", className)}>
      <h2 className="text-[1.35rem] font-[640] tracking-[-0.02em]">
        {labels.title ?? "Sign in"}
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
            className="w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none"
          />
        </div>

        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-password" className="text-[0.8rem] font-medium text-(--kv-muted)">Password</label>
          <PasswordInput
            id="kavach-password"
            value={password}
            onChange={e => setPassword(e.target.value)}
            placeholder={labels.passwordPlaceholder ?? "••••••••"}
            required
            autoComplete="current-password"
            disabled={isLoading}
          />
          {forgotPasswordUrl && (
            <a href={forgotPasswordUrl} className="mt-[0.1rem] self-end text-[0.78rem] text-(--kv-muted) no-underline hover:text-foreground hover:underline hover:underline-offset-2">
              Forgot password?
            </a>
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
          {isLoading ? "Signing in…" : (labels.submitButton ?? "Sign in")}
        </button>
      </form>

      {signUpUrl && (
        <p className="text-[0.85rem] text-(--kv-muted)">
          Don&apos;t have an account?{" "}
          <a href={signUpUrl} className="text-(--kv-accent) no-underline font-[550] hover:underline hover:underline-offset-2">Sign up</a>
        </p>
      )}
    </div>
  )
}
