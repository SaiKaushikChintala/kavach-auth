"use client"
// components/auth/sign-out-button.tsx

import { signOut } from "./auth-provider"

type SignOutButtonProps = {
  label?: string
  className?: string
}

export function SignOutButton({ label = "Sign out", className }: SignOutButtonProps) {
  return (
    <button onClick={signOut} className={className} type="button">
      {label}
    </button>
  )
}
