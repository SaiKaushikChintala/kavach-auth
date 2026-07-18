// components/auth/device-icon.tsx
// Phone/computer icon for a session's user agent — shared by the sessions
// list in the demo home page and the UserProfile Security tab.

export function isMobileUserAgent(userAgent: string | null): boolean {
  if (!userAgent) return false
  return /Mobi|Android|iPhone|iPad|iPod|Windows Phone|BlackBerry|webOS/i.test(userAgent)
}

// Coarse "Browser on OS" summary for end-user-facing UI — order matters,
// since e.g. Edge and Opera also match the Chrome/Safari substrings
const BROWSERS: [RegExp, string][] = [
  [/Edg\//, "Edge"],
  [/OPR\//, "Opera"],
  [/Chrome\//, "Chrome"],
  [/CriOS\//, "Chrome"],
  [/Firefox\//, "Firefox"],
  [/FxiOS\//, "Firefox"],
  [/Version\/.*Safari\//, "Safari"],
]

const OSES: [RegExp, string][] = [
  [/Windows/, "Windows"],
  // iOS UAs contain "like Mac OS X" for legacy compatibility — must check
  // before the macOS pattern or iPhones misreport as Macs
  [/iPhone|iPad|iPod/, "iOS"],
  [/Mac OS X/, "macOS"],
  [/Android/, "Android"],
  [/Linux/, "Linux"],
]

export function describeUserAgent(userAgent: string | null): string {
  if (!userAgent) return "Unknown device"
  if (userAgent === "node") return "API client"

  const browser = BROWSERS.find(([re]) => re.test(userAgent))?.[1]
  const os = OSES.find(([re]) => re.test(userAgent))?.[1]

  if (browser && os) return `${browser} on ${os}`
  return browser ?? os ?? "Unknown device"
}

type DeviceIconProps = {
  userAgent: string | null
  className?: string
}

export function DeviceIcon({ userAgent, className = "h-5 w-5" }: DeviceIconProps) {
  const mobile = isMobileUserAgent(userAgent)
  return (
    <span role="img" aria-label={mobile ? "Phone" : "Computer"}>
      {mobile ? (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth={2}
          strokeLinecap="round"
          strokeLinejoin="round"
          className={className}
        >
          <rect width="14" height="20" x="5" y="2" rx="2" ry="2" />
          <path d="M12 18h.01" />
        </svg>
      ) : (
        <svg
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth={2}
          strokeLinecap="round"
          strokeLinejoin="round"
          className={className}
        >
          <rect width="20" height="14" x="2" y="3" rx="2" />
          <line x1="8" x2="16" y1="21" y2="21" />
          <line x1="12" x2="12" y1="17" y2="21" />
        </svg>
      )}
    </span>
  )
}
