import { defineConfig } from "vitest/config";

// Test files run side by side. The database-backed ones empty their tables, so each worker gets a database of its own.
export default defineConfig({ test: { setupFiles: ["tests/helpers/workerDatabase.ts"] } });
