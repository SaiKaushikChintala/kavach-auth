import Link from "next/link";
import { createServerHelpers } from "@/lib/auth/server";
import { UserProfile } from "@/components/auth";

import { kavach } from "@/kavach.config";

const { requireAuth } = createServerHelpers(kavach);

export default async function AccountPage(): Promise<React.ReactElement> {
  await requireAuth();

  return (
    <main className="flex-1 w-full max-w-3xl mx-auto flex flex-col gap-5 px-6 py-10 sm:py-14">
      <Link
        href="/"
        className="text-sm text-foreground/50 hover:text-foreground/80 transition-colors self-start"
      >
        ← Back
      </Link>

      <UserProfile
        forgotPasswordUrl="/forgot-password"
        providers={["google", "github"]}
      />
    </main>
  );
}
