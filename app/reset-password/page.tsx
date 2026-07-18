"use client";

import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { ResetPasswordForm } from "@/components/auth";

import { SIGN_IN_PATH } from "@/lib/routes";

function ResetPassword(): React.ReactElement {
  const token = useSearchParams().get("token") ?? "";
  return <ResetPasswordForm token={token} signInUrl={SIGN_IN_PATH} />;
}

export default function ResetPasswordPage(): React.ReactElement {
  return (
    <main className="flex-1 flex items-center justify-center p-8">
      <Suspense fallback={null}>
        <ResetPassword />
      </Suspense>
    </main>
  );
}
