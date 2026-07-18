"use client"
// components/auth/user-button.tsx
// Avatar trigger + dropdown: "Manage account" (links to the UserProfile
// page) and "Sign out".

import { useEffect, useRef, useState } from "react"
import { cn } from "@/lib/utils"
import { useUser, signOut } from "./auth-provider"
import { Avatar } from "./avatar"

type UserButtonProps = {
  // Where "Manage account" navigates — mount <UserProfile /> there
  accountUrl?: string
  className?: string
}

const menuItem =
  "block w-full rounded-(--kv-radius-sm) border-0 bg-transparent px-[0.65rem] py-[0.55rem] text-left text-[0.85rem] text-foreground no-underline cursor-pointer transition-colors hover:bg-(--kv-surface-hover)"

export function UserButton({ accountUrl = "/account", className }: UserButtonProps) {
  const { user } = useUser()
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return

    const handleClick = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false)
    }

    document.addEventListener("mousedown", handleClick)
    document.addEventListener("keydown", handleKey)
    return () => {
      document.removeEventListener("mousedown", handleClick)
      document.removeEventListener("keydown", handleKey)
    }
  }, [open])

  if (!user) return null

  return (
    <div ref={rootRef} className={cn("relative inline-flex", className)}>
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        aria-haspopup="menu"
        aria-expanded={open}
        className="flex cursor-pointer rounded-full border-0 bg-transparent p-0 leading-none transition-[filter] hover:*:brightness-110 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2"
      >
        <Avatar src={user.image} name={user.name} />
      </button>

      {open && (
        <div
          role="menu"
          className="absolute top-[calc(100%+0.5rem)] right-0 z-50 flex w-64 flex-col overflow-hidden rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) shadow-(--kv-shadow)"
        >
          <div className="flex items-center gap-[0.65rem] border-b border-(--kv-border) p-[0.9rem]">
            <Avatar src={user.image} name={user.name} />
            <div className="min-w-0">
              <p className="truncate text-[0.85rem] font-semibold">{user.name ?? "Unnamed"}</p>
              <p className="truncate text-[0.75rem] text-(--kv-muted)">{user.email}</p>
            </div>
          </div>

          <div className="flex flex-col p-[0.35rem]">
            <a href={accountUrl} role="menuitem" className={menuItem}>
              Manage account
            </a>
            <button
              type="button"
              role="menuitem"
              onClick={() => signOut()}
              className={cn(menuItem, "text-(--kv-danger)")}
            >
              Sign out
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
