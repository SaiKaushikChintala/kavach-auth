"use client"
// components/auth/oauth-button.tsx

type OAuthButtonProps = {
  provider: "google" | "github" | "facebook" | "apple" | "microsoft" | "linkedin" | (string & {})
  label?: string
  className?: string
  // "signup" rejects the OAuth callback if this identity already has an
  // account instead of silently logging them in — default "signin"
  intent?: "signin" | "signup"
}

export function OAuthButton({ provider, label, className, intent = "signin" }: OAuthButtonProps) {
  const handleClick = () => {
    window.location.assign(`/api/auth/oauth/${provider}?intent=${intent}`)
  }

  const defaultLabel = `Continue with ${provider.charAt(0).toUpperCase() + provider.slice(1)}`

  return (
    <button onClick={handleClick} className={className} type="button">
      {label ?? defaultLabel}
    </button>
  )
}
