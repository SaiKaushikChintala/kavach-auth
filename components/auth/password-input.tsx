"use client"
// components/auth/password-input.tsx
// Password field with a show/hide toggle.

import { useState, type ChangeEvent } from "react"

import { cn } from "@/lib/utils"

type PasswordInputProps = {
  id: string
  value: string
  onChange: (e: ChangeEvent<HTMLInputElement>) => void
  placeholder?: string
  autoComplete?: string
  required?: boolean
  disabled?: boolean
  invalid?: boolean
}

export function PasswordInput({
  id,
  value,
  onChange,
  placeholder,
  autoComplete,
  required,
  disabled,
  invalid,
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false)

  return (
    <div className="relative flex w-full">
      <input
        id={id}
        type={visible ? "text" : "password"}
        value={value}
        onChange={onChange}
        placeholder={placeholder}
        autoComplete={autoComplete}
        required={required}
        disabled={disabled}
        className={cn(
          "min-w-0 flex-1 rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] pr-10 text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none",
          invalid && "border-(--kv-danger)"
        )}
      />
      <button
        type="button"
        onClick={() => setVisible(v => !v)}
        disabled={disabled}
        aria-label={visible ? "Hide password" : "Show password"}
        aria-pressed={visible}
        className="absolute top-1/2 right-[0.45rem] -translate-y-1/2 flex items-center justify-center rounded-[0.4rem] border-0 bg-transparent p-[0.3rem] text-(--kv-faint) transition-colors hover:enabled:text-foreground disabled:cursor-default disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2"
      >
        {visible ? (
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" className="size-4">
            <path d="M9.88 9.88a3 3 0 1 0 4.24 4.24" />
            <path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68" />
            <path d="M6.61 6.61A13.53 13.53 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61" />
            <line x1="2" x2="22" y1="2" y2="22" />
          </svg>
        ) : (
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" className="size-4">
            <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z" />
            <circle cx="12" cy="12" r="3" />
          </svg>
        )}
      </button>
    </div>
  )
}
