// components/auth/avatar.tsx
// Standalone avatar — image if the user has one (OAuth-provider-supplied),
// otherwise a fallback icon.

import { cn } from "@/lib/utils"

type AvatarProps = {
  src?: string | null
  name?: string | null
  className?: string
}

export function Avatar({ src, name, className }: AvatarProps) {
  if (src) {
    return (
      // Avatar host is whichever OAuth provider the user signed in with, so
      // it can't be statically allow-listed for next/image's remotePatterns.
      // eslint-disable-next-line @next/next/no-img-element
      <img
        src={src}
        alt={name ?? "Profile picture"}
        className={cn("size-[2.4rem] shrink-0 rounded-full border border-(--kv-border) object-cover", className)}
        referrerPolicy="no-referrer"
      />
    )
  }

  return (
    <div
      role="img"
      aria-label="Default profile icon"
      className={cn(
        "flex size-[2.4rem] shrink-0 items-center justify-center rounded-full border border-(--kv-border) bg-(--kv-accent-soft) font-semibold text-(--kv-accent)",
        className
      )}
    >
      <svg viewBox="0 0 24 24" fill="currentColor" className="size-[1.2rem]">
        <path d="M12 12c2.71 0 4.9-2.19 4.9-4.9S14.71 2.2 12 2.2 7.1 4.39 7.1 7.1 9.29 12 12 12Zm0 2.45c-3.27 0-9.8 1.64-9.8 4.9v2.45h19.6v-2.45c0-3.26-6.53-4.9-9.8-4.9Z" />
      </svg>
    </div>
  )
}
