// lib/email.ts
// Low-level email glue — sends via Resend if RESEND_API_KEY is set, otherwise
// logs to the console. Kavach never imports this itself; the callbacks in
// lib/auth-emails.ts render the template with it, and kavach.config.ts wires
// those callbacks in.

import { Resend } from "resend"

const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null

// Resend's sandbox mode (no verified sending domain) only allows delivery to
// the account owner's own address — set DEV_EMAIL to your Resend account
// email to receive real test sends before you verify a domain.
const DEV_EMAIL = process.env.DEV_EMAIL
const FROM = process.env.EMAIL_FROM ?? "onboarding@resend.dev"

type SendEmailArgs = {
  to: string
  subject: string
  html: string
}

export async function sendEmail({ to, subject, html }: SendEmailArgs): Promise<void> {
  if (!resend) {
    console.log(`[kavach] (no RESEND_API_KEY set — logging instead) → ${to}: ${subject}\n${html}`)
    return
  }

  const recipient = process.env.NODE_ENV !== "production" && DEV_EMAIL ? DEV_EMAIL : to

  const { error } = await resend.emails.send({
    from: FROM,
    to: recipient,
    subject,
    html,
  })

  if (error) {
    console.error("[kavach] Resend send failed:", error)
    throw new Error("Failed to send email")
  }
}

// ─── Template ─────────────────────────────────────────────────────────────────
// One inline-styled, table-based layout (email clients ignore stylesheets)
// shared by every auth email. The URL is also printed as plain text under the
// button so recipients can see exactly where it leads before clicking.

const PRODUCT_NAME = process.env.EMAIL_PRODUCT_NAME ?? "Kavach"

// Email clients don't support oklch or CSS variables, so the app's mint accent
// (--kv-accent, oklch(0.62 0.13 165)) is expressed here as sRGB hex. ACCENT is
// dark enough to carry white button text at a bold weight; ACCENT_DARK gives
// the small uppercase eyebrow enough contrast on white.
const ACCENT = "#0e9a6b"       // mint — buttons
const ACCENT_DARK = "#0a7550"  // darker mint — the product-name eyebrow
const PAGE_BG = "#eef3f1"      // faint mint-tinted page background
const DIVIDER = "#e4ebe8"      // mint-biased hairline

// Escape user-controlled values (e.g. a requested new email address) before
// interpolating them into email HTML — the address regex allows < and >.
export const escapeHtml = (value: string): string =>
  value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")

type RenderEmailArgs = {
  heading: string
  body: string          // plain sentence(s); HTML-escaped content only
  buttonText?: string   // omit both to send a notice-only email
  url?: string
  footer?: string       // defaults to the "you can ignore this" line
}

export function renderEmail({ heading, body, buttonText, url, footer }: RenderEmailArgs): string {
  const action =
    buttonText && url
      ? `
        <tr><td style="padding:28px 0 8px;">
          <a href="${url}"
             style="display:inline-block;background:${ACCENT};color:#ffffff;text-decoration:none;font-size:15px;font-weight:600;padding:12px 28px;border-radius:8px;">
            ${buttonText}
          </a>
        </td></tr>
        <tr><td style="padding:4px 0 0;font-size:12px;line-height:1.6;color:#6b7280;word-break:break-all;">
          Or copy this link: ${url}
        </td></tr>`
      : ""

  return `<!doctype html>
<html>
  <head>
    <meta name="color-scheme" content="light" />
    <meta name="supported-color-schemes" content="light" />
  </head>
  <body style="margin:0;padding:0;background:${PAGE_BG};">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:${PAGE_BG};padding:32px 16px;">
      <tr><td align="center">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0"
               style="max-width:480px;background:#ffffff;border-radius:12px;border:1px solid ${DIVIDER};padding:36px 40px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
          <tr><td style="font-size:13px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:${ACCENT_DARK};padding-bottom:20px;">
            ${PRODUCT_NAME}
          </td></tr>
          <tr><td style="font-size:20px;font-weight:600;color:#0f1a16;padding-bottom:12px;">
            ${heading}
          </td></tr>
          <tr><td style="font-size:15px;line-height:1.65;color:#374151;">
            ${body}
          </td></tr>
          ${action}
          <tr><td style="padding-top:28px;border-top:1px solid ${DIVIDER};margin-top:28px;">
            <p style="margin:24px 0 0;font-size:12px;line-height:1.6;color:#9ca3af;">
              ${footer ?? "If you didn't request this, you can safely ignore this email."}
            </p>
          </td></tr>
        </table>
      </td></tr>
    </table>
  </body>
</html>`
}
