"use client";

import { ForgotPasswordForm, useSession } from "@/components/auth";

import { SIGN_IN_PATH } from "@/lib/routes";

export default function ForgotPasswordPage(): React.ReactElement {
  const { status } = useSession();
  const authenticated = status === "authenticated";

  return (
    <main className="flex-1 flex items-center justify-center p-8">
      <ForgotPasswordForm
        signInUrl={SIGN_IN_PATH}
        backUrl={authenticated ? "/account" : undefined}
        backLabel={authenticated ? "Back to account" : undefined}
      />
    </main>
  );
}
