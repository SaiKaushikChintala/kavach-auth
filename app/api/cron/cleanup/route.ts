// app/api/cron/cleanup/route.ts
// Prunes expired sessions (including rotation tombstones), used/expired
// verification tokens, and orphaned token families. vercel.json schedules this
// daily; Vercel Cron calls it with `Authorization: Bearer ${CRON_SECRET}`.
// Any other scheduler works the same way — just send the header.

import { kavach } from "@/kavach.config"

export async function GET(request: Request): Promise<Response> {
  const secret = process.env.CRON_SECRET
  if (!secret) {
    return Response.json(
      { error: "CRON_SECRET is not set — cleanup is disabled" },
      { status: 503 }
    )
  }
  if (request.headers.get("authorization") !== `Bearer ${secret}`) {
    return Response.json({ error: "Unauthorized" }, { status: 401 })
  }

  const deleted = await kavach.cleanup()
  return Response.json({ ok: true, deleted })
}
