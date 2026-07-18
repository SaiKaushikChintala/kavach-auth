"use client";

import { Suspense, useEffect } from "react";
import { useSearchParams } from "next/navigation";
import { SignUpForm, useUser } from "@/components/auth";

import { AFTER_SIGN_IN_PATH, SIGN_IN_PATH } from "@/lib/routes";

function SignUpFormWithError(): React.ReactElement {
  const searchParams = useSearchParams();
  const initialError =
    searchParams.get("error") === "no_account"
      ? "No account found for that login — sign up to create one."
      : undefined;
  const { status } = useUser();

  // Already signed in (e.g. after AuthProvider's silent refresh) — leave
  useEffect(() => {
    if (status === "authenticated") window.location.assign(AFTER_SIGN_IN_PATH);
  }, [status]);

  return (
    <SignUpForm
      providers={["google", "github"]}
      signInUrl={SIGN_IN_PATH}
      initialError={initialError}
      onSuccess={() => {
        window.location.assign(AFTER_SIGN_IN_PATH);
      }}
    />
  );
}

export default function SignUpPage(): React.ReactElement {
  return (
    <main className="flex-1 flex items-center justify-center p-8">
      <Suspense fallback={null}>
        <SignUpFormWithError />
      </Suspense>
    </main>
  );
}
