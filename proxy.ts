// Next.js 16 renamed Middleware to Proxy — same file convention, root level
import { authMiddleware } from "@/lib/auth/middleware";

import { AFTER_SIGN_IN_PATH, SIGN_IN_PATH, SIGN_UP_PATH } from "@/lib/routes";

export default authMiddleware({
  publicRoutes: [
    SIGN_IN_PATH,
    SIGN_UP_PATH,
    "/forgot-password",
    "/reset-password",
    // Cron cleanup self-authenticates with CRON_SECRET; the fail-closed proxy
    // would otherwise redirect Vercel Cron's request to the sign-in page.
    "/api/cron/:path*",
  ],
  signInPage: SIGN_IN_PATH,
  authRoutes: [SIGN_IN_PATH, SIGN_UP_PATH],
  afterSignInPage: AFTER_SIGN_IN_PATH,
});

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
