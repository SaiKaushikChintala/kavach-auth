// lib/auth-emails.ts
// The auth email callbacks wired into kavach.config.ts. Each renders the shared
// branded template (lib/email.ts) and hands it to sendEmail — which sends via
// Resend, or logs to the console in dev when no RESEND_API_KEY is set. Change
// the subjects/copy here to change what lands in users' inboxes.

import { escapeHtml, renderEmail, sendEmail } from "@/lib/email"
import type {
  SendVerificationEmailFn,
  SendPasswordResetEmailFn,
  SendEmailChangeFn,
  SendEmailChangeNoticeFn,
} from "@/lib/auth/types"

export const sendVerification: SendVerificationEmailFn = async ({ to, url }) => {
  await sendEmail({
    to,
    subject: "Verify your email",
    html: renderEmail({
      heading: "Verify your email",
      body: "Confirm your email address to finish setting up your account.",
      buttonText: "Verify email",
      url,
    }),
  })
}

export const sendPasswordReset: SendPasswordResetEmailFn = async ({ to, url }) => {
  await sendEmail({
    to,
    subject: "Reset your password",
    html: renderEmail({
      heading: "Reset your password",
      body: "Someone requested a password reset for this account. If this was you, use the button below — the link expires in 1 hour.",
      buttonText: "Reset password",
      url,
    }),
  })
}

// Confirmation goes to the NEW address — clicking it commits the change.
export const sendEmailChange: SendEmailChangeFn = async ({ to, url }) => {
  await sendEmail({
    to,
    subject: "Confirm your new email address",
    html: renderEmail({
      heading: "Confirm your new email",
      body: "Confirm this as the new email address for your account. The link expires in 1 hour.",
      buttonText: "Confirm new email",
      url,
    }),
  })
}

// Security notice to the OLD address — the owner's alarm bell.
export const sendEmailChangeNotice: SendEmailChangeNoticeFn = async ({ to, newEmail }) => {
  await sendEmail({
    to,
    subject: "Your account email is being changed",
    html: renderEmail({
      heading: "Your email is being changed",
      body: `A request was made to change your account email to <strong>${escapeHtml(newEmail)}</strong>. If this was you, no action is needed.`,
      footer: "If this wasn't you, reset your password immediately — someone may have access to your account.",
    }),
  })
}
