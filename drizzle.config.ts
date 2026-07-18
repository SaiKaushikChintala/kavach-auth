// drizzle.config.ts — drizzle-kit CLI config (migrations / push / studio).
// Only used if you choose Drizzle over Prisma. Mirrors prisma.config.ts.

import "dotenv/config"
import { defineConfig } from "drizzle-kit"

export default defineConfig({
  schema: "./drizzle/schema.ts",
  out: "./drizzle/migrations",
  dialect: "postgresql",
  dbCredentials: {
    url: process.env.DATABASE_URL!,
  },
})
