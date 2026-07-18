import "dotenv/config"
import { defineConfig } from "prisma/config"

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: {
    path: "prisma/migrations",
  },
  datasource: {
    // Read directly from the environment (rather than prisma's env()) so
    // `prisma generate` still works on a fresh clone before .env exists.
    url: process.env.DATABASE_URL ?? "",
  },
})
