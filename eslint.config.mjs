import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Prisma 7 generated client — not source we own.
    ".generated/**",
  ]),
  {
    rules: {
      // Allow intentionally-unused params (common for shared callback signatures).
      "@typescript-eslint/no-unused-vars": [
        "warn",
        { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
      ],
    },
  },
  {
    // The Prisma and Drizzle adapters are ORM-agnostic bridges: they accept
    // whatever model delegate / db object the consumer's generated client
    // provides, without depending on that client's (project-specific)
    // generated types. `any` is the honest type here — every call site casts
    // its result to the adapter's own types before it reaches consumers.
    files: [
      "lib/auth/adapters/drizzle.ts",
      "lib/auth/adapters/prisma.ts",
    ],
    rules: {
      "@typescript-eslint/no-explicit-any": "off",
    },
  },
]);

export default eslintConfig;
