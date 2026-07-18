"use client"
// components/auth/index.ts

export {
  AuthProvider,
  useSession,
  useUser,
  signIn,
  signOut,
  getConnectedAccounts,
  connectAccount,
  unlinkAccount,
} from "./auth-provider"
export type { ConnectedAccount } from "./auth-provider"
export { ProviderIcon } from "./provider-icons"
export { OAuthButton } from "./oauth-button"
export { SignOutButton } from "./sign-out-button"
export { ProtectedRoute } from "./protected-route"
export { SignInForm } from "./sign-in-form"
export { SignUpForm } from "./sign-up-form"
export { ForgotPasswordForm } from "./forgot-password-form"
export { ResetPasswordForm } from "./reset-password-form"
export { VerifyEmailBanner } from "./verify-email-banner"
export { Avatar } from "./avatar"
export { DeviceIcon, isMobileUserAgent, describeUserAgent } from "./device-icon"
export { UserButton } from "./user-button"
export { UserProfile } from "./user-profile"
export { PasswordInput } from "./password-input"
