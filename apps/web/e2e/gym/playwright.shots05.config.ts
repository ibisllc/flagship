import base from "./playwright.gym.config.js";
import { defineConfig } from "@playwright/test";

/**
 * 0.5 UI review captures (docs/runbooks/0.5-plan.md step E): the gym's static webapp server and mock seams, running
 * only shots05.spec.ts (not a gym scenario, so it is outside the registry). Opt-in:
 *
 *   SHOTS05_DIR=/abs/out SHOTS05_LANG=fr GYM_WEBAPP_PORT=8895 \
 *     npx playwright test -c apps/web/e2e/gym/playwright.shots05.config.ts
 */
export default defineConfig({
  ...base,
  testMatch: /shots05\.spec\.ts$/,
  reporter: [["list"]],
});
