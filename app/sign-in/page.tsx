"use client";

import { Suspense, useEffect } from "react";
import { useSearchParams } from "next/navigation";
import { SignInForm, useUser } from "@/components/auth";

import { AFTER_SIGN_IN_PATH, SIGN_UP_PATH } from "@/lib/routes";

function SignInFormWithCallback(): React.ReactElement {
  const searchParams = useSearchParams();
  const callbackUrl = searchParams.get("callbackUrl") || AFTER_SIGN_IN_PATH;
  const { status } = useUser();

  // An expired access token bounces users here via the proxy, then
  // AuthProvider silently refreshes and they're authenticated again — send
  // them back where they were headed instead of stranding them on the form.
  useEffect(() => {
    if (status === "authenticated") window.location.assign(callbackUrl);
  }, [status, callbackUrl]);
  const error = searchParams.get("error");
  const initialError =
    error === "account_exists"
      ? "An account with this email already exists — sign in instead."
      : error === "oauth_expired"
        ? "That sign-in attempt expired — please try again."
        : error === "oauth_failed"
          ? "Something went wrong signing in with that provider — please try again."
        : undefined;

  return (
    <SignInForm
      providers={["google", "github"]}
      signUpUrl={SIGN_UP_PATH}
      forgotPasswordUrl="/forgot-password"
      initialError={initialError}
      onSuccess={() => {
        window.location.assign(callbackUrl);
      }}
    />
  );
}

export default function SignInPage(): React.ReactElement {
  return (
    <main className="flex-1 flex items-center justify-center p-8">
      <Suspense fallback={null}>
        <SignInFormWithCallback />
      </Suspense>
    </main>
  );
}
