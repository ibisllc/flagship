/**
 * Web adapter — WRAPS the existing Playwright rig (apps/web/e2e), it does not
 * reinvent it (§12-G3). It invokes the gym Playwright config (chromium +
 * self-contained static webapp server, no backend), then maps Playwright's JSON
 * report + attached screenshots into the gym artifact.
 *
 * The deterministic verdict = Playwright's pass/fail for the scenario's spec.
 * Screenshots are pulled from the scenario's `gym-screenshot:<point>`
 * attachments and copied into the run dir.
 */

import { spawn } from "node:child_process";
import { readFileSync, existsSync, copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { Scenario } from "../scenario.js";
import type { ScreenshotRef } from "../results.js";
import type { AdapterContext, AdapterOutcome, SurfaceAdapter } from "./types.js";

const GYM_CONFIG_REL = "apps/web/e2e/gym/playwright.gym.config.ts";

/** Escape a literal string for safe use inside a Playwright `--grep` regex. */
function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Minimal shape of the Playwright JSON reporter output we consume. */
interface PwAttachment {
  name: string;
  path?: string;
  contentType?: string;
}
interface PwTestResult {
  status?: string;
  duration?: number;
  attachments?: PwAttachment[];
}
interface PwTest {
  results?: PwTestResult[];
}
interface PwSpec {
  title?: string;
  ok?: boolean;
  tests?: PwTest[];
}
interface PwSuite {
  specs?: PwSpec[];
  suites?: PwSuite[];
}
interface PwReport {
  suites?: PwSuite[];
  stats?: { expected?: number; unexpected?: number; flaky?: number };
}

function walkSpecs(suite: PwSuite, out: PwSpec[]): void {
  for (const s of suite.specs ?? []) out.push(s);
  for (const child of suite.suites ?? []) walkSpecs(child, out);
}

/** Longer than any gym spec's own test.setTimeout (the sweeps take 420 s) plus
 *  chromium and the static server starting, so a slow spec fails on its own
 *  timeout with its own error rather than being cut off here. */
const RUN_CEILING_MS = 600_000;

/**
 * Run the Playwright CLI in its own process group. If it outlives the ceiling,
 * the whole group goes (Playwright, chromium and the static webServer): killing
 * only the top process used to leave the static server holding its port, so
 * every later scenario failed in under a second (CI sets reuseExistingServer
 * off).
 */
function runPlaywright(
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(join(cwd, "node_modules", ".bin", "playwright"), args, { cwd, env, detached: true });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    const killGroup = () => {
      try {
        if (child.pid) process.kill(-child.pid, "SIGKILL");
      } catch {
        // Already gone.
      }
    };
    const timer = setTimeout(() => {
      stderr += `\n[gym] Playwright ran past ${RUN_CEILING_MS / 1000} s and was stopped.`;
      killGroup();
    }, RUN_CEILING_MS);
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ status: null, stdout, stderr: `${stderr}\n${String(e)}` });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      // Anything Playwright left behind in its group (a webServer) goes too.
      killGroup();
      resolve({ status: code, stdout, stderr });
    });
  });
}

export class WebAdapter implements SurfaceAdapter {
  readonly surface = "web" as const;

  async available(ctx: AdapterContext): Promise<{ ok: boolean; reason?: string }> {
    const cfg = join(ctx.repoRoot, GYM_CONFIG_REL);
    if (!existsSync(cfg)) return { ok: false, reason: `gym Playwright config missing at ${GYM_CONFIG_REL}` };
    // The Playwright CLI is a workspace dep; node_modules/.bin/playwright.
    const bin = join(ctx.repoRoot, "node_modules", ".bin", "playwright");
    if (!existsSync(bin)) return { ok: false, reason: "playwright not installed (run npm install)" };
    return { ok: true };
  }

  async run(scenario: Scenario, ctx: AdapterContext): Promise<AdapterOutcome> {
    const started = Date.now();
    const pwOutput = mkdtempSync(join(tmpdir(), "gym-pw-"));
    const jsonPath = join(pwOutput, "report.json");

    // Invoke Playwright against the gym config. `scenario.harness` selects the
    // spec by its test TITLE. Playwright's `--grep` is a REGEX, so a title with
    // a metacharacter (`+`, `(`, `.`, …) would silently mismatch ("No tests
    // found") — escape it to a literal, anchored to end-of-line so one title
    // never prefix-matches another's longer title.
    const grep = escapeRegex(scenario.harness) + "$";
    const res = await runPlaywright(
      ["test", "--config", GYM_CONFIG_REL, "--grep", grep],
      ctx.repoRoot,
      { ...process.env, GYM_PW_OUTPUT: pwOutput, GYM_PW_JSON: jsonPath },
    );

    const log = [res.stdout ?? "", res.stderr ?? ""].join("\n").trim();
    const screenshots: ScreenshotRef[] = [];
    let passed = res.status === 0;

    if (existsSync(jsonPath)) {
      try {
        const report = JSON.parse(readFileSync(jsonPath, "utf8")) as PwReport;
        const specs: PwSpec[] = [];
        for (const suite of report.suites ?? []) walkSpecs(suite, specs);
        // The grep narrows to our scenario's spec(s); require all matched ok.
        if (specs.length > 0) passed = specs.every((s) => s.ok !== false);
        // Pull screenshots into the run dir. Prefer the scenario's named
        // `gym-screenshot:<point>` captures; also keep Playwright's own
        // failure screenshot (named "screenshot") so a FAILED scenario still
        // yields a frame for triage + the advisory judge.
        let n = 0;
        for (const spec of specs) {
          for (const t of spec.tests ?? []) {
            for (const r of t.results ?? []) {
              for (const a of r.attachments ?? []) {
                if (!a.path || !existsSync(a.path)) continue;
                let point: string | null = null;
                if (a.name.startsWith("gym-screenshot:")) point = a.name.slice("gym-screenshot:".length);
                else if (a.name === "screenshot" && (a.contentType ?? "").includes("png")) point = "failure";
                if (!point) continue;
                const fname = `${scenario.id}-${point}-web-${n++}.png`;
                const dest = join(ctx.runDir, "screenshots", fname);
                copyFileSync(a.path, dest);
                screenshots.push({ point, path: join("screenshots", fname) });
              }
            }
          }
        }
      } catch {
        // Malformed report: fall back to the exit code as the verdict.
      }
    }

    rmSync(pwOutput, { recursive: true, force: true });
    return {
      passed,
      durationMs: Date.now() - started,
      screenshots,
      log: log.slice(-4000),
    };
  }
}
