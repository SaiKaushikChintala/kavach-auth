"use client"
// components/auth/user-profile.tsx
// Full account management UI — a sidebar card with a Profile pane (avatar,
// name, email, connected accounts) and a Security pane (change password,
// active devices, delete account).

import { useEffect, useState, type FormEvent } from "react"
import { cn } from "@/lib/utils"
import {
  useUser,
  useSession,
  signOut,
  getConnectedAccounts,
  connectAccount,
  unlinkAccount,
  type ConnectedAccount,
} from "./auth-provider"
import { csrfHeaders } from "@/lib/auth/csrf-client"
import { Avatar } from "./avatar"
import { DeviceIcon, describeUserAgent } from "./device-icon"
import { PasswordInput } from "./password-input"
import { ProviderIcon } from "./provider-icons"

// Title-cases a provider id for display: "github" → "GitHub", "okta" → "Okta".
const PROVIDER_NAMES: Record<string, string> = {
  google: "Google",
  github: "GitHub",
  facebook: "Facebook",
  apple: "Apple",
  microsoft: "Microsoft",
  linkedin: "LinkedIn",
}
const providerName = (id: string): string =>
  PROVIDER_NAMES[id] ?? id.charAt(0).toUpperCase() + id.slice(1)

type SessionSummary = {
  id: string
  userAgent: string | null
  ipAddress: string | null
  location: string | null
  lastUsedAt: string
  expiresAt: string
}

// What to show for a session's "where": geo location if the host provides it
// (Vercel geo headers), otherwise the raw public IP so a self-hoster can still
// spot an unfamiliar session. The loopback address only ever appears in local
// dev — no request from another machine can carry it — so surface it as a
// plain-English "Local device" rather than the meaningless "::1".
const describeLocation = (
  location: string | null,
  ipAddress: string | null
): string | null => {
  if (location) return location
  if (ipAddress === "::1" || ipAddress === "127.0.0.1") return "Local device"
  return ipAddress
}

// "just now" / "5 minutes ago" / "3 hours ago" / "2 days ago"
const timeAgo = (iso: string): string => {
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (seconds < 60) return "just now"
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} minute${minutes === 1 ? "" : "s"} ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} hour${hours === 1 ? "" : "s"} ago`
  const days = Math.floor(hours / 24)
  return `${days} day${days === 1 ? "" : "s"} ago`
}


// ─── Sidebar icons ──────────────────────────────────────────────────────────

const IconProfile = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <circle cx="12" cy="8" r="4" /><path d="M4 21a8 8 0 0 1 16 0" />
  </svg>
)
const IconSecurity = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 2 4 5v6c0 5 3.5 8.5 8 10 4.5-1.5 8-5 8-10V5Z" />
  </svg>
)

type UserProfileProps = {
  // Where to send someone who's forgotten their current password entirely —
  // shown as a link inside the change-password form
  forgotPasswordUrl?: string
  // OAuth providers the app supports, shown in "Connected accounts" so users
  // can connect the ones they haven't yet. Omit to hide the section.
  providers?: string[]
  className?: string
}

const validatePassword = (password: string): string | null => {
  if (password.length < 8) return "Password must be at least 8 characters"
  if (!/[A-Z]/.test(password)) return "Password must contain an uppercase letter"
  if (!/[0-9]/.test(password)) return "Password must contain a number"
  return null
}

export function UserProfile({ forgotPasswordUrl, providers, className }: UserProfileProps) {
  const [tab, setTab] = useState<"profile" | "security">("profile")

  return (
    <div className={cn("grid w-full grid-cols-[15rem_1fr] rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) shadow-(--kv-shadow) max-[40rem]:grid-cols-1", className)}>
      <aside className="flex flex-col gap-6 rounded-l-(--kv-radius) border-r border-(--kv-border) bg-(--kv-nav) px-4 py-6 max-[40rem]:flex-row max-[40rem]:items-center max-[40rem]:gap-4 max-[40rem]:rounded-l-none max-[40rem]:rounded-t-(--kv-radius) max-[40rem]:border-r-0 max-[40rem]:border-b">
        <div className="px-2 py-1 max-[40rem]:hidden">
          <p className="m-0 text-[0.98rem] font-[640] tracking-[-0.01em]">Account</p>
          <p className="mt-[0.2rem] text-[0.76rem] text-(--kv-muted)">Manage your account info</p>
        </div>
        <nav className="flex flex-col gap-[0.15rem] max-[40rem]:flex-row">
          <button
            type="button"
            className="flex cursor-pointer items-center gap-[0.65rem] rounded-(--kv-radius-sm) border-0 bg-transparent px-[0.6rem] py-[0.55rem] text-left text-sm font-medium text-(--kv-muted) transition-colors hover:bg-(--kv-surface-hover) hover:text-foreground [&_svg]:size-[1.05rem] [&_svg]:opacity-85 aria-[current=true]:bg-(--kv-accent-soft) aria-[current=true]:text-(--kv-accent) aria-[current=true]:[&_svg]:opacity-100"
            aria-current={tab === "profile"}
            onClick={() => setTab("profile")}
          >
            <IconProfile />
            Profile
          </button>
          <button
            type="button"
            className="flex cursor-pointer items-center gap-[0.65rem] rounded-(--kv-radius-sm) border-0 bg-transparent px-[0.6rem] py-[0.55rem] text-left text-sm font-medium text-(--kv-muted) transition-colors hover:bg-(--kv-surface-hover) hover:text-foreground [&_svg]:size-[1.05rem] [&_svg]:opacity-85 aria-[current=true]:bg-(--kv-accent-soft) aria-[current=true]:text-(--kv-accent) aria-[current=true]:[&_svg]:opacity-100"
            aria-current={tab === "security"}
            onClick={() => setTab("security")}
          >
            <IconSecurity />
            Security
          </button>
        </nav>
      </aside>

      <div className="min-w-0 rounded-r-(--kv-radius) px-8 py-[1.9rem] max-[40rem]:rounded-r-none max-[40rem]:rounded-b-(--kv-radius)">
        <h2 className="mb-6 text-[1.05rem] font-[620] tracking-[-0.01em]">
          {tab === "profile" ? "Profile details" : "Security"}
        </h2>
        {tab === "profile" ? (
          <ProfileTab providers={providers} />
        ) : (
          <SecurityTab forgotPasswordUrl={forgotPasswordUrl} />
        )}
      </div>
    </div>
  )
}

// ─── Profile Tab ────────────────────────────────────────────────────────────

function ProfileTab({ providers }: { providers?: string[] }) {
  const { user, status } = useUser()
  const { session, refresh } = useSession()
  const [name, setName] = useState(user?.name ?? "")
  const [editing, setEditing] = useState(false)
  const [isLoading, setIsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  // email change — a two-step flow: the confirmation link lands in the NEW
  // inbox; nothing changes until it's clicked
  const [emailEditing, setEmailEditing] = useState(false)
  const [newEmail, setNewEmail] = useState("")
  const [emailPassword, setEmailPassword] = useState("")
  const [emailSent, setEmailSent] = useState(false)
  const [emailError, setEmailError] = useState<string | null>(null)
  const [emailLoading, setEmailLoading] = useState(false)

  if (status === "loading") return <p className="text-[0.85rem] text-(--kv-muted)">Loading…</p>
  if (!user) return null

  const handleEmailChange = async (e: FormEvent) => {
    e.preventDefault()
    setEmailError(null)
    setEmailLoading(true)
    try {
      const res = await fetch("/api/auth/send-email-change", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        credentials: "include",
        body: JSON.stringify({
          newEmail: newEmail.trim(),
          ...(emailPassword ? { password: emailPassword } : {}),
        }),
      })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setEmailError(data.error ?? "Failed to request email change")
        return
      }
      setEmailSent(true)
    } catch {
      setEmailError("Network error")
    } finally {
      setEmailLoading(false)
    }
  }

  const handleSave = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    if (!name.trim()) {
      setError("Name is required")
      return
    }
    setIsLoading(true)
    try {
      const res = await fetch("/api/auth/profile", {
        method: "PATCH",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        credentials: "include",
        body: JSON.stringify({ name: name.trim() }),
      })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setError(data.error ?? "Failed to update profile")
        return
      }
      await refresh()
      setEditing(false)
    } catch {
      setError("Network error")
    } finally {
      setIsLoading(false)
    }
  }

  // ─── Edit name ──
  if (editing) {
    return (
      <div className="flex flex-col gap-5">
        <form onSubmit={handleSave} className="flex max-w-[22rem] flex-col gap-[0.85rem]">
          <div className="flex flex-col gap-[0.35rem]">
            <label htmlFor="kavach-profile-name" className="text-[0.8rem] font-medium text-(--kv-muted)">Name</label>
            <input
              id="kavach-profile-name"
              type="text"
              value={name}
              onChange={e => setName(e.target.value)}
              disabled={isLoading}
              required
              className="w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none"
            />
          </div>
          {error && <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">{error}</p>}
          <div className="flex items-center gap-2">
            <button type="submit" disabled={isLoading} className="mt-[0.15rem] cursor-pointer rounded-(--kv-radius-sm) border-0 bg-(--kv-accent) px-4 py-[0.62rem] text-[0.9rem] font-semibold text-(--kv-accent-fg) transition-opacity hover:enabled:opacity-90 disabled:cursor-default disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2">
              {isLoading ? "Saving…" : "Save"}
            </button>
            <button
              type="button"
              className="cursor-pointer rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-[0.9rem] py-2 text-[0.85rem] font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover)"
              disabled={isLoading}
              onClick={() => { setName(user.name ?? ""); setError(null); setEditing(false) }}
            >
              Cancel
            </button>
          </div>
        </form>
      </div>
    )
  }

  // ─── Change email ──
  if (emailEditing) {
    return (
      <div className="flex flex-col gap-5">
        {emailSent ? (
          <>
            <p className="text-[0.85rem] text-(--kv-muted)">
              Confirmation sent to <strong>{newEmail.trim()}</strong> — your email
              changes when you click the link in that inbox.
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                className="cursor-pointer rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-[0.9rem] py-2 text-[0.85rem] font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover)"
                onClick={() => {
                  setEmailEditing(false); setEmailSent(false); setNewEmail(""); setEmailPassword("")
                }}
              >
                Done
              </button>
            </div>
          </>
        ) : (
          <form onSubmit={handleEmailChange} className="flex max-w-[22rem] flex-col gap-[0.85rem]">
            <div className="flex flex-col gap-[0.35rem]">
              <label htmlFor="kavach-new-email" className="text-[0.8rem] font-medium text-(--kv-muted)">New email address</label>
              <input
                id="kavach-new-email"
                type="email"
                value={newEmail}
                onChange={e => setNewEmail(e.target.value)}
                disabled={emailLoading}
                required
                className="w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none"
              />
            </div>
            {user.hasPassword && (
              <div className="flex flex-col gap-[0.35rem]">
                <label htmlFor="kavach-email-password" className="text-[0.8rem] font-medium text-(--kv-muted)">Current password</label>
                <PasswordInput
                  id="kavach-email-password"
                  value={emailPassword}
                  onChange={e => setEmailPassword(e.target.value)}
                  autoComplete="current-password"
                  disabled={emailLoading}
                />
              </div>
            )}
            {emailError && <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">{emailError}</p>}
            <div className="flex items-center gap-2">
              <button type="submit" disabled={emailLoading} className="mt-[0.15rem] cursor-pointer rounded-(--kv-radius-sm) border-0 bg-(--kv-accent) px-4 py-[0.62rem] text-[0.9rem] font-semibold text-(--kv-accent-fg) transition-opacity hover:enabled:opacity-90 disabled:cursor-default disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2">
                {emailLoading ? "Sending…" : "Send confirmation"}
              </button>
              <button
                type="button"
                className="cursor-pointer rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-[0.9rem] py-2 text-[0.85rem] font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover)"
                disabled={emailLoading}
                onClick={() => { setEmailEditing(false); setNewEmail(""); setEmailPassword(""); setEmailError(null) }}
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </div>
    )
  }

  // ─── Default view ──
  return (
    <div className="flex flex-col gap-5">
      <dl className="m-0 flex flex-col">
        <ProfileRow
          label="Profile"
          value={
            <>
              <Avatar src={user.image} name={user.name} />
              <span>{user.name ?? "Unnamed"}</span>
            </>
          }
        >
          <button type="button" className="shrink-0 cursor-pointer border-0 bg-transparent px-[0.1rem] py-[0.2rem] text-[0.82rem] font-[560] text-(--kv-accent) transition-opacity hover:underline hover:underline-offset-2" onClick={() => { setName(user.name ?? ""); setEditing(true) }}>
            Update profile
          </button>
        </ProfileRow>

        <ProfileRow
          label="Email address"
          value={
            <>
              {user.email}{" "}
              {user.emailVerified ? (
                <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full px-[0.48rem] py-[0.18rem] text-[0.66rem] font-semibold leading-none bg-(--kv-accent-soft) text-(--kv-accent)">Verified</span>
              ) : (
                <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full px-[0.48rem] py-[0.18rem] text-[0.66rem] font-semibold leading-none bg-(--kv-surface-hover) text-(--kv-muted)">Unverified</span>
              )}
            </>
          }
        >
          <button type="button" className="shrink-0 cursor-pointer border-0 bg-transparent px-[0.1rem] py-[0.2rem] text-[0.82rem] font-[560] text-(--kv-accent) transition-opacity hover:underline hover:underline-offset-2" onClick={() => setEmailEditing(true)}>
            Change
          </button>
        </ProfileRow>

        {providers && providers.length > 0 && (
          <ConnectedAccountsRow providers={providers} />
        )}

        <ProfileRow label="User ID" value={<code className="overflow-hidden text-ellipsis font-mono text-[0.78rem] font-normal text-(--kv-muted)">{session?.userId ?? user.id}</code>} />
      </dl>
    </div>
  )
}

function ProfileRow({
  label,
  value,
  children,
  align,
}: {
  label: string
  value: React.ReactNode
  children?: React.ReactNode
  align?: "top"
}) {
  return (
    <div className={cn("grid grid-cols-[9rem_1fr] items-center gap-4 border-t border-(--kv-border) py-[1.1rem] first:border-t-0 first:pt-0 max-[40rem]:grid-cols-1 max-[40rem]:gap-[0.4rem]", align === "top" && "items-start")}>
      <dt className={cn("text-[0.82rem] text-(--kv-muted)", align === "top" && "pt-[0.4rem]")}>{label}</dt>
      <dd className="m-0 flex min-w-0 flex-wrap items-center justify-between gap-[0.4rem_0.75rem] text-[0.875rem] font-medium">
        <span className="inline-flex min-w-0 flex-1 flex-wrap items-center gap-[0.35rem_0.55rem]">{value}</span>
        {children}
      </dd>
    </div>
  )
}

// ─── Connected Accounts (row with ⋯ menus + Connect dropdown) ────────────────

function ConnectedAccountsRow({ providers }: { providers: string[] }) {
  const { user } = useUser()
  const [accounts, setAccounts] = useState<ConnectedAccount[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  // which menu is open: a provider id (⋯ row menu) or "__connect__"
  const [openMenu, setOpenMenu] = useState<string | null>(null)
  // provider currently mid-disconnect, so its row can show a busy state
  const [disconnecting, setDisconnecting] = useState<string | null>(null)

  useEffect(() => {
    getConnectedAccounts()
      .then(setAccounts)
      .catch(() => setError("Failed to load connected accounts"))

    // Surface the ?linked= / ?error= the connect redirect leaves behind, once.
    const params = new URLSearchParams(window.location.search)
    const linked = params.get("linked")
    const err = params.get("error")
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (linked) setNotice(`${providerName(linked)} connected.`)
    else if (err === "already_linked")
      setError("That account is already connected to a different user.")
    else if (err === "link_failed")
      setError("Couldn't connect that account — please try again.")
    if (linked || err) window.history.replaceState({}, "", window.location.pathname)
  }, [])

  // close any open menu on an outside click
  useEffect(() => {
    if (!openMenu) return
    const close = () => setOpenMenu(null)
    document.addEventListener("click", close)
    return () => document.removeEventListener("click", close)
  }, [openMenu])

  const linked = new Set(accounts?.map(a => a.provider) ?? [])
  const connectable = providers.filter(p => !linked.has(p))
  // The server refuses to unlink the last sign-in method (LastAuthMethodError)
  // — mirror that here so the option isn't offered in the first place, rather
  // than letting someone click Disconnect and land on an error.
  const canDisconnect = (accounts?.length ?? 0) > 1 || !!user?.hasPassword

  const disconnect = async (provider: string) => {
    setDisconnecting(provider)
    setError(null)
    const res = await unlinkAccount(provider)
    setDisconnecting(null)
    if (!res.ok) {
      setError(res.error ?? "Failed to disconnect")
      return
    }
    setAccounts(prev => prev?.filter(a => a.provider !== provider) ?? null)
    setNotice(`${providerName(provider)} disconnected.`)
  }

  return (
    <div className={cn("grid grid-cols-[9rem_1fr] items-center gap-4 border-t border-(--kv-border) py-[1.1rem] first:border-t-0 first:pt-0 max-[40rem]:grid-cols-1 max-[40rem]:gap-[0.4rem]", "items-start")}>
      <dt className={cn("text-[0.82rem] text-(--kv-muted)", "pt-[0.4rem]")}>Connected accounts</dt>
      <dd className="flex flex-col items-stretch justify-start gap-[0.55rem]">
        {notice && <p className="text-[0.85rem] text-(--kv-muted)">{notice}</p>}
        {error && <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">{error}</p>}

        {accounts === null ? (
          <p className="text-[0.85rem] text-(--kv-muted)">Loading…</p>
        ) : (
          <div className="flex flex-col gap-[0.6rem]">
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {accounts.map(a => (
                <li key={a.provider} className="flex flex-wrap items-center gap-[0.8rem] rounded-(--kv-radius-sm) border border-(--kv-border) bg-(--kv-surface) px-[0.8rem] py-[0.65rem] text-[0.85rem]">
                  <span className="inline-flex size-8 shrink-0 items-center justify-center rounded-[7px] bg-(--kv-surface-hover) text-foreground [&_svg]:size-[1.1rem]">
                    <ProviderIcon provider={a.provider} />
                  </span>
                  <div className="min-w-0 flex-1 [&>p]:m-0 [&>p:first-child]:font-[550]">
                    <p>{providerName(a.provider)}</p>
                    <p className="mt-[0.1rem] text-[0.76rem] text-(--kv-muted)">
                      Connected {new Date(a.createdAt).toLocaleDateString()}
                    </p>
                  </div>

                  {!canDisconnect ? (
                    // The only sign-in method left — offering Disconnect here
                    // would just bounce off the server's LastAuthMethodError,
                    // so don't offer it at all.
                    <span className="inline-flex shrink-0 items-center whitespace-nowrap rounded-full px-[0.48rem] py-[0.18rem] text-[0.66rem] font-semibold leading-none bg-(--kv-surface-hover) text-(--kv-muted)">Primary</span>
                  ) : (
                    <div className="relative shrink-0">
                      <button
                        type="button"
                        className="flex size-[1.9rem] cursor-pointer items-center justify-center rounded-[6px] border-0 bg-transparent text-(--kv-muted) transition-colors hover:bg-(--kv-surface-hover) hover:text-foreground [&_svg]:size-[1.2rem]"
                        aria-label={`${providerName(a.provider)} options`}
                        onClick={e => { e.stopPropagation(); setOpenMenu(openMenu === a.provider ? null : a.provider) }}
                      >
                        <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                          <circle cx="5" cy="12" r="1.6" /><circle cx="12" cy="12" r="1.6" /><circle cx="19" cy="12" r="1.6" />
                        </svg>
                      </button>
                      {openMenu === a.provider && (
                        <div className={cn("absolute z-30 flex min-w-[12.5rem] flex-col gap-[0.1rem] rounded-[11px] border border-(--kv-border) bg-(--kv-card) p-[0.3rem] shadow-(--kv-shadow)", "top-[calc(100%+0.3rem)] right-0")}>
                          <button
                            type="button"
                            className={cn("flex w-full cursor-pointer items-center gap-[0.6rem] rounded-[7px] border-0 bg-transparent px-[0.6rem] py-[0.5rem] text-left text-[0.85rem] text-foreground hover:bg-(--kv-surface-hover)", "text-(--kv-danger)")}
                            disabled={disconnecting === a.provider}
                            onClick={() => {
                              setOpenMenu(null); setNotice(null); setError(null)
                              disconnect(a.provider)
                            }}
                          >
                            {disconnecting === a.provider ? "Disconnecting…" : "Disconnect"}
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </li>
              ))}
            </ul>

            {connectable.length > 0 && (
              <div className={cn("relative shrink-0", "self-start")}>
                <button
                  type="button"
                  className="inline-flex cursor-pointer items-center gap-[0.45rem] border-0 bg-transparent px-[0.1rem] pt-[0.35rem] pb-[0.15rem] text-[0.83rem] font-[560] text-(--kv-accent) hover:underline hover:underline-offset-2 [&_svg]:size-[0.95rem]"
                  aria-haspopup="true"
                  aria-expanded={openMenu === "__connect__"}
                  onClick={e => { e.stopPropagation(); setOpenMenu(openMenu === "__connect__" ? null : "__connect__") }}
                >
                  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} strokeLinecap="round" aria-hidden="true">
                    <path d="M12 5v14M5 12h14" />
                  </svg>
                  Connect account
                </button>
                {openMenu === "__connect__" && (
                  <div className={cn("absolute z-30 flex min-w-[12.5rem] flex-col gap-[0.1rem] rounded-[11px] border border-(--kv-border) bg-(--kv-card) p-[0.3rem] shadow-(--kv-shadow)", "top-[calc(100%+0.2rem)] left-0")}>
                    <div className="px-[0.6rem] pt-[0.4rem] pb-[0.3rem] text-[0.68rem] font-semibold tracking-[0.08em] text-(--kv-faint) uppercase">Connect a provider</div>
                    {connectable.map(p => (
                      <button
                        key={p}
                        type="button"
                        className="flex w-full cursor-pointer items-center gap-[0.6rem] rounded-[7px] border-0 bg-transparent px-[0.6rem] py-[0.5rem] text-left text-[0.85rem] text-foreground hover:bg-(--kv-surface-hover)"
                        onClick={() => connectAccount(p)}
                      >
                        <span className={cn("inline-flex size-8 shrink-0 items-center justify-center rounded-[7px] bg-(--kv-surface-hover) text-foreground [&_svg]:size-[1.1rem]", "size-[1.65rem] [&_svg]:size-4")}>
                          <ProviderIcon provider={p} />
                        </span>
                        {providerName(p)}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </dd>
    </div>
  )
}

// ─── Security Tab ───────────────────────────────────────────────────────────

function SecurityTab({ forgotPasswordUrl }: { forgotPasswordUrl?: string }) {
  return (
    <div className="flex flex-col gap-5">
      <ChangePasswordSection forgotPasswordUrl={forgotPasswordUrl} />
      <SessionsSection />
      <DeleteAccountSection />
    </div>
  )
}

function ChangePasswordSection({ forgotPasswordUrl }: { forgotPasswordUrl?: string }) {
  const [editing, setEditing] = useState(false)
  const [currentPassword, setCurrentPassword] = useState("")
  const [newPassword, setNewPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const [isLoading, setIsLoading] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError(null)
    const pwError = validatePassword(newPassword)
    if (pwError) { setError(pwError); return }
    if (newPassword !== confirm) { setError("New passwords do not match"); return }

    setIsLoading(true)
    try {
      const res = await fetch("/api/auth/update-password", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        credentials: "include",
        body: JSON.stringify({ currentPassword, newPassword }),
      })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setError(data.error ?? "Failed to update password")
        return
      }
      setDone(true)
      window.location.assign("/sign-in")
    } catch {
      setError("Network error")
    } finally {
      setIsLoading(false)
    }
  }

  if (done) {
    return (
      <section className="flex flex-col gap-4 rounded-(--kv-radius) border border-(--kv-border) px-[1.3rem] py-[1.2rem]">
        <h3 className="m-0 text-[0.92rem] font-semibold tracking-[-0.01em]">Change password</h3>
        <p className="text-[0.85rem] text-(--kv-muted)">Password updated — redirecting to sign in…</p>
      </section>
    )
  }

  if (!editing) {
    return (
      <section className="flex flex-col gap-4 rounded-(--kv-radius) border border-(--kv-border) px-[1.3rem] py-[1.2rem]">
        <div className="flex items-center justify-between gap-4">
          <h3 className="m-0 text-[0.92rem] font-semibold tracking-[-0.01em]">Password</h3>
          <button type="button" className="shrink-0 cursor-pointer border-0 bg-transparent px-[0.1rem] py-[0.2rem] text-[0.82rem] font-[560] text-(--kv-accent) transition-opacity hover:underline hover:underline-offset-2" onClick={() => setEditing(true)}>
            Change
          </button>
        </div>
      </section>
    )
  }

  return (
    <section className="flex flex-col gap-4 rounded-(--kv-radius) border border-(--kv-border) px-[1.3rem] py-[1.2rem]">
      <h3 className="m-0 text-[0.92rem] font-semibold tracking-[-0.01em]">Change password</h3>
      <form onSubmit={handleSubmit} className="flex flex-col gap-[0.85rem]">
        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-current-password" className="text-[0.8rem] font-medium text-(--kv-muted)">Current password</label>
          <PasswordInput
            id="kavach-current-password"
            value={currentPassword}
            onChange={e => setCurrentPassword(e.target.value)}
            autoComplete="current-password"
            required
            disabled={isLoading}
          />
          {forgotPasswordUrl && (
            <a href={forgotPasswordUrl} className="mt-[0.1rem] self-end text-[0.78rem] text-(--kv-muted) no-underline hover:text-foreground hover:underline hover:underline-offset-2">
              Forgot your current password?
            </a>
          )}
        </div>
        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-new-password" className="text-[0.8rem] font-medium text-(--kv-muted)">New password</label>
          <PasswordInput
            id="kavach-new-password"
            value={newPassword}
            onChange={e => setNewPassword(e.target.value)}
            autoComplete="new-password"
            required
            disabled={isLoading}
          />
        </div>
        <div className="flex flex-col gap-[0.35rem]">
          <label htmlFor="kavach-confirm-password" className="text-[0.8rem] font-medium text-(--kv-muted)">Confirm new password</label>
          <PasswordInput
            id="kavach-confirm-password"
            value={confirm}
            onChange={e => setConfirm(e.target.value)}
            autoComplete="new-password"
            required
            disabled={isLoading}
          />
        </div>
        {error && <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">{error}</p>}
        <div className="flex items-center gap-2">
          <button type="submit" disabled={isLoading} className="mt-[0.15rem] cursor-pointer rounded-(--kv-radius-sm) border-0 bg-(--kv-accent) px-4 py-[0.62rem] text-[0.9rem] font-semibold text-(--kv-accent-fg) transition-opacity hover:enabled:opacity-90 disabled:cursor-default disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-(--kv-accent) focus-visible:outline-offset-2">
            {isLoading ? "Updating…" : "Update password"}
          </button>
          <button
            type="button"
            className="cursor-pointer rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-[0.9rem] py-2 text-[0.85rem] font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover)"
            disabled={isLoading}
            onClick={() => {
              setCurrentPassword(""); setNewPassword(""); setConfirm(""); setError(null); setEditing(false)
            }}
          >
            Cancel
          </button>
        </div>
      </form>
    </section>
  )
}

function SessionsSection() {
  const { session } = useSession()
  const [sessions, setSessions] = useState<SessionSummary[] | null>(null)
  const [revoking, setRevoking] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    fetch("/api/auth/sessions", { credentials: "include" })
      .then(res => res.json())
      .then(data => setSessions(data.sessions ?? []))
      .catch(() => setError("Failed to load sessions"))
  }, [])

  const revoke = async (id: string) => {
    setRevoking(id)
    try {
      const res = await fetch(`/api/auth/sessions/${id}`, {
        method: "DELETE",
        headers: csrfHeaders(),
        credentials: "include",
      })
      if (res.ok) setSessions(prev => prev?.filter(s => s.id !== id) ?? null)
    } finally {
      setRevoking(null)
    }
  }

  const signOutAll = async () => {
    await fetch("/api/auth/sessions", {
      method: "DELETE",
      headers: csrfHeaders(),
      credentials: "include",
    })
    window.location.assign("/sign-in")
  }

  return (
    <section className="flex flex-col gap-4 rounded-(--kv-radius) border border-(--kv-border) px-[1.3rem] py-[1.2rem]">
      <h3 className="m-0 text-[0.92rem] font-semibold tracking-[-0.01em]">Active devices</h3>
      {error && <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">{error}</p>}
      {sessions === null ? (
        <p className="text-[0.85rem] text-(--kv-muted)">Loading…</p>
      ) : (
        <>
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {sessions.map(s => (
              <li key={s.id} className="flex flex-wrap items-center gap-[0.8rem] rounded-(--kv-radius-sm) border border-(--kv-border) bg-(--kv-surface) px-[0.8rem] py-[0.65rem] text-[0.85rem]">
                <span className="inline-flex size-8 shrink-0 items-center justify-center rounded-[7px] bg-(--kv-surface-hover) text-foreground [&_svg]:size-[1.1rem]">
                  <DeviceIcon userAgent={s.userAgent} />
                </span>
                <div className="min-w-0 flex-1 [&>p]:m-0 [&>p:first-child]:font-[550]">
                  <p>
                    {describeUserAgent(s.userAgent)}{" "}
                    {s.id === session?.sessionId && <span className={cn("inline-flex shrink-0 items-center whitespace-nowrap rounded-full px-[0.48rem] py-[0.18rem] text-[0.66rem] font-semibold leading-none bg-(--kv-accent-soft) text-(--kv-accent)", "ml-[0.35rem]")}>this device</span>}
                  </p>
                  <p className="mt-[0.1rem] text-[0.76rem] text-(--kv-muted)">
                    {[
                      describeLocation(s.location, s.ipAddress),
                      `last used ${timeAgo(s.lastUsedAt)}`,
                    ].filter(Boolean).join(" · ")}
                  </p>
                </div>
                {s.id !== session?.sessionId && (
                  <button
                    type="button"
                    className="shrink-0 cursor-pointer rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-[0.75rem] py-[0.35rem] text-[0.78rem] font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover)"
                    disabled={revoking === s.id}
                    onClick={() => revoke(s.id)}
                  >
                    {revoking === s.id ? "Revoking…" : "Revoke"}
                  </button>
                )}
              </li>
            ))}
          </ul>
          {sessions.length > 1 && (
            <button type="button" className="cursor-pointer self-start border-0 bg-transparent p-0 text-[0.82rem] font-medium text-(--kv-danger) hover:underline hover:underline-offset-2" onClick={signOutAll}>
              Sign out of all devices
            </button>
          )}
        </>
      )}
    </section>
  )
}

function DeleteAccountSection() {
  const { user } = useUser()
  const [confirming, setConfirming] = useState(false)
  const [confirmText, setConfirmText] = useState("")
  const [password, setPassword] = useState("")
  const [isLoading, setIsLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const handleDelete = async () => {
    setIsLoading(true)
    setError(null)
    try {
      const res = await fetch("/api/auth/account", {
        method: "DELETE",
        headers: { "Content-Type": "application/json", ...csrfHeaders() },
        credentials: "include",
        body: JSON.stringify(password ? { password } : {}),
      })
      if (!res.ok) {
        const data = await res.json().catch(() => ({}))
        setError(data.error ?? "Failed to delete account")
        return
      }
      await signOut()
    } catch {
      setError("Network error")
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <section className={cn("flex flex-col gap-4 rounded-(--kv-radius) border border-(--kv-border) px-[1.3rem] py-[1.2rem]", "border-[color-mix(in_srgb,var(--kv-danger)_30%,transparent)]")}>
      <h3 className={cn("m-0 text-[0.92rem] font-semibold tracking-[-0.01em]", "text-(--kv-danger)")}>Delete account</h3>
      <p className="text-[0.85rem] text-(--kv-muted)">
        Permanently deletes your account, sessions, and linked data. This cannot be undone.
      </p>
      {!confirming ? (
        <button type="button" className="cursor-pointer self-start rounded-(--kv-radius-sm) border border-[color-mix(in_srgb,var(--kv-danger)_45%,transparent)] bg-transparent px-4 py-2 text-[0.85rem] font-medium text-(--kv-danger) transition-colors hover:bg-[color-mix(in_srgb,var(--kv-danger)_10%,transparent)]" onClick={() => setConfirming(true)}>
          Delete account
        </button>
      ) : (
        <div className="flex flex-col gap-[0.85rem]">
          <div className="flex flex-col gap-[0.35rem]">
            <label htmlFor="kavach-delete-confirm" className="text-[0.8rem] font-medium text-(--kv-muted)">
              Type <strong>DELETE</strong> to confirm
            </label>
            <input
              id="kavach-delete-confirm"
              type="text"
              value={confirmText}
              onChange={e => setConfirmText(e.target.value)}
              disabled={isLoading}
              className="w-full rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-(--kv-surface) px-[0.8rem] py-[0.58rem] text-[0.9rem] text-foreground transition-colors placeholder:text-(--kv-faint) focus:border-(--kv-accent) focus:bg-(--kv-card) focus:outline-none"
            />
          </div>
          {user?.hasPassword && (
            <div className="flex flex-col gap-[0.35rem]">
              <label htmlFor="kavach-delete-password" className="text-[0.8rem] font-medium text-(--kv-muted)">Current password</label>
              <PasswordInput
                id="kavach-delete-password"
                value={password}
                onChange={e => setPassword(e.target.value)}
                autoComplete="current-password"
                disabled={isLoading}
              />
            </div>
          )}
          {error && <p className="text-[0.83rem] leading-[1.45] text-(--kv-danger)" role="alert">{error}</p>}
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="cursor-pointer rounded-(--kv-radius-sm) border-0 bg-(--kv-danger) px-4 py-[0.6rem] text-[0.85rem] font-[550] text-white transition-opacity hover:enabled:opacity-90 disabled:cursor-default disabled:opacity-50"
              disabled={confirmText !== "DELETE" || isLoading}
              onClick={handleDelete}
            >
              {isLoading ? "Deleting…" : "Permanently delete"}
            </button>
            <button
              type="button"
              className="cursor-pointer rounded-(--kv-radius-sm) border border-(--kv-border-strong) bg-transparent px-[0.9rem] py-2 text-[0.85rem] font-medium text-foreground transition-colors hover:enabled:bg-(--kv-surface-hover)"
              disabled={isLoading}
              onClick={() => { setConfirming(false); setConfirmText(""); setPassword(""); setError(null) }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}
    </section>
  )
}
