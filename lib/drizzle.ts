// lib/drizzle.ts
// Drizzle db instance — the alternative to lib/prisma.ts.
// Uses node-postgres (the `pg` Pool) so it works with any Postgres, Neon
// included. Swap kavach.config.ts's adapter to use this:
//
//   import { createDrizzleAdapter } from "@/lib/auth/adapters/drizzle"
//   import { db } from "@/lib/drizzle"
//   import { schema } from "@/drizzle/schema"
//   ...
//   adapter: createDrizzleAdapter(db, schema),

import { drizzle } from "drizzle-orm/node-postgres"
import { Pool } from "pg"

import { schema } from "@/drizzle/schema"

// Reuse a single pool across hot reloads in dev
const globalForDb = globalThis as unknown as { pool?: Pool }

const pool =
  globalForDb.pool ?? new Pool({ connectionString: process.env.DATABASE_URL! })

if (process.env.NODE_ENV !== "production") globalForDb.pool = pool

export const db = drizzle(pool, { schema })
