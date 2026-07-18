// components/dev-dashboard.tsx
// A development-only reference view: renders the raw session, user, and active
// session data so you can see exactly what Kavach exposes while building
// against it. Swap this out for your real signed-in home page.
// Styled with the same --kv-* tokens as the auth components.

import Link from "next/link";

import { createServerHelpers } from "@/lib/auth/server";
import { VerifyEmailBanner, UserButton, DeviceIcon } from "@/components/auth";
import { describeUserAgent } from "@/components/auth/device-icon";
import { kavach } from "@/kavach.config";
import { SIGN_IN_PATH, SIGN_UP_PATH, ACCOUNT_PATH } from "@/lib/routes";

const { getSession, getUser, getSessions } = createServerHelpers(kavach);

const DOCS_URL = "https://kavach-auth-docs.vercel.app";

// Geo location when the host provides it, else the raw public IP; the loopback
// address (local dev only) reads as "Local device" rather than a bare "::1".
const describeLocation = (
  location: string | null,
  ipAddress: string | null
): string | null => {
  if (location) return location;
  if (ipAddress === "::1" || ipAddress === "127.0.0.1") return "Local device";
  return ipAddress;
};

function DetailRow({
  label,
  value,
  mono,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
}): React.ReactElement {
  return (
    <div className="flex items-baseline justify-between gap-4 py-2.5 border-b border-(--kv-border) last:border-0">
      <dt className="text-sm text-(--kv-muted) shrink-0">{label}</dt>
      <dd
        className={`text-sm font-medium text-right break-all ${mono ? "font-mono text-xs text-(--kv-muted)" : ""}`}
      >
        {value}
      </dd>
    </div>
  );
}

function SectionCard({
  title,
  badge,
  children,
}: {
  title: string;
  badge?: React.ReactNode;
  children: React.ReactNode;
}): React.ReactElement {
  return (
    <section className="rounded-(--kv-radius) border border-(--kv-border) bg-(--kv-card) p-6 shadow-(--kv-shadow)">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-xs font-semibold tracking-[0.09em] uppercase text-(--kv-muted)">
          {title}
        </h2>
        {badge}
      </div>
      {children}
    </section>
  );
}

export async function DevDashboard({
  justVerified,
}: {
  justVerified: boolean;
}): Promise<React.ReactElement> {
  const session = await getSession();

  if (!session) {
    return (
      <main className="flex-1 flex flex-col items-center justify-center gap-6 p-8">
        <h1 className="text-3xl font-semibold tracking-tight">Kavach Auth</h1>
        <p className="text-(--kv-muted) text-center max-w-sm">
          You are not signed in. Create an account or sign in to see your
          profile and active sessions here.
        </p>
        <div className="flex gap-3">
          <Link
            href={SIGN_IN_PATH}
            className="rounded-(--kv-radius-sm) bg-(--kv-accent) text-(--kv-accent-fg) px-5 py-2.5 text-sm font-semibold hover:opacity-90 transition-opacity"
          >
            Sign in
          </Link>
          <Link
            href={SIGN_UP_PATH}
            className="rounded-(--kv-radius-sm) border border-(--kv-border-strong) px-5 py-2.5 text-sm font-medium hover:bg-(--kv-surface-hover) transition-colors"
          >
            Create account
          </Link>
        </div>
      </main>
    );
  }

  const [user, sessions] = await Promise.all([getUser(), getSessions()]);

  return (
    <main className="flex-1 w-full max-w-3xl mx-auto flex flex-col gap-5 p-6 sm:p-8">
      <header className="flex items-start justify-between gap-4">
        <div>
          <p className="text-[0.68rem] font-semibold tracking-[0.14em] uppercase text-(--kv-faint) mb-1.5">
            Development dashboard
          </p>
          <h1 className="text-2xl font-semibold tracking-tight">
            Welcome{user?.name ? `, ${user.name}` : ""}
          </h1>
          <p className="text-sm text-(--kv-muted) mt-1">
            Raw session &amp; user data — for building against Kavach, not end users
          </p>
          <a
            href={DOCS_URL}
            target="_blank"
            rel="noreferrer"
            className="mt-2.5 inline-flex text-sm font-semibold text-(--kv-accent) hover:underline underline-offset-2"
          >
            Read the docs ↗
          </a>
        </div>
        <UserButton />
      </header>

      {justVerified && (
        <div className="rounded-xl border border-(--kv-accent-soft) bg-(--kv-accent-soft) p-4 text-sm font-medium text-(--kv-accent)">
          Your email has been verified.
        </div>
      )}

      {user && !user.emailVerified && !justVerified && <VerifyEmailBanner />}

      <div className="grid sm:grid-cols-2 gap-4">
        <SectionCard title="Profile">
          <dl>
            <DetailRow label="Name" value={user?.name ?? "—"} />
            <DetailRow label="Email" value={user?.email ?? "—"} />
            <DetailRow
              label="Email verified"
              value={
                user?.emailVerified ? (
                  <span className="text-(--kv-accent)">Yes</span>
                ) : (
                  <span className="text-(--kv-muted)">No</span>
                )
              }
            />
            <DetailRow label="User ID" value={user?.id ?? session.userId} mono />
            <DetailRow
              label="Joined"
              value={user ? new Date(user.createdAt).toLocaleDateString() : "—"}
            />
          </dl>
        </SectionCard>

        <SectionCard title="Current session">
          <dl>
            <DetailRow label="Session ID" value={session.sessionId} mono />
          </dl>
          <Link
            href={ACCOUNT_PATH}
            className="mt-4 inline-flex text-sm font-semibold text-(--kv-accent) hover:underline underline-offset-2"
          >
            Manage account →
          </Link>
        </SectionCard>
      </div>

      <SectionCard
        title="Active sessions"
        badge={
          <span className="text-xs rounded-full bg-(--kv-surface-hover) text-(--kv-muted) px-2 py-0.5">
            {sessions.length}
          </span>
        }
      >
        <ul className="flex flex-col gap-2.5">
          {sessions.map((s) => {
            const isCurrent = s.id === session.sessionId;
            return (
              <li
                key={s.id}
                className={`rounded-(--kv-radius-sm) p-3.5 text-sm border ${
                  isCurrent
                    ? "border-[color-mix(in_srgb,var(--kv-accent)_45%,transparent)] bg-(--kv-accent-soft)"
                    : "border-(--kv-border) bg-(--kv-surface)"
                }`}
              >
                <div className="flex items-center gap-3">
                  <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-(--kv-surface-hover) text-(--kv-muted)">
                    <DeviceIcon userAgent={s.userAgent} />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 mb-0.5">
                      <p className="truncate font-medium">{describeUserAgent(s.userAgent)}</p>
                      {isCurrent && (
                        <span className="text-[0.68rem] font-semibold rounded-full bg-(--kv-accent-soft) text-(--kv-accent) px-2 py-0.5 shrink-0">
                          this device
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-(--kv-muted) truncate">
                      {[
                        describeLocation(s.location, s.ipAddress),
                        `last used ${new Date(s.lastUsedAt).toLocaleString()}`,
                      ]
                        .filter(Boolean)
                        .join(" · ")}
                    </p>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      </SectionCard>

      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm">
        <p className="font-medium text-amber-700 dark:text-amber-300">
          Sending email needs Resend
        </p>
        <p className="mt-1 text-amber-700/80 dark:text-amber-300/80">
          Set <code className="font-mono">RESEND_API_KEY</code> to send verification
          and password-reset emails. On Resend&apos;s sandbox (no verified domain),
          delivery is limited to your own account email — set{" "}
          <code className="font-mono">DEV_EMAIL</code> to receive test sends, and
          verify a domain you own (free on Resend) to email real users.
        </p>
      </div>
    </main>
  );
}
