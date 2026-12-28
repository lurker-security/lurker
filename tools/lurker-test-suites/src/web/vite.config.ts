import react from "@vitejs/plugin-react"
import { defineConfig } from "vitest/config"

export default defineConfig({
  plugins: [react()],
  build: { assetsInlineLimit: 0 },
  test: { setupFiles: ["./tests/setup.ts"], environment: "jsdom", restoreMocks: true },
})
