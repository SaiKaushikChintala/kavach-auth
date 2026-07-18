// lib/routes.ts
// Central source of truth for auth route paths — override via env vars in
// production without touching code. Used by proxy.ts (edge), kavach.config.ts
// (server), and the sign-in/sign-up pages (client), so these must stay
// NEXT_PUBLIC_-prefixed to be readable from client components too.

export const SIGN_IN_PATH = process.env.NEXT_PUBLIC_SIGN_IN_PATH ?? "/sign-in"
export const SIGN_UP_PATH = process.env.NEXT_PUBLIC_SIGN_UP_PATH ?? "/sign-up"
export const AFTER_SIGN_IN_PATH = process.env.NEXT_PUBLIC_AFTER_SIGN_IN_PATH ?? "/"
export const AFTER_SIGN_OUT_PATH = process.env.NEXT_PUBLIC_AFTER_SIGN_OUT_PATH ?? "/"
export const ACCOUNT_PATH = process.env.NEXT_PUBLIC_ACCOUNT_PATH ?? "/account"
