import { defineConfig } from 'vitest/config';

/** `npm run test:interop`; the unit tests (vitest.config.ts) never run this suite. */
export default defineConfig({
  test: {
    environment: 'node',
    globals: false,
    include: ['interop/**/*.test.ts'],
    globalSetup: ['interop/support/artifacts.ts'],
    // Every wait inside a test has its own shorter limit, which says what was missing.
    testTimeout: 90_000,
    hookTimeout: 30_000,
  },
});
