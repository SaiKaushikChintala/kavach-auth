import { DevDashboard } from "@/components/dev-dashboard";

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ verified?: string }>;
}): Promise<React.ReactElement> {
  const justVerified = (await searchParams).verified === "true";

  return <DevDashboard justVerified={justVerified} />;
}
