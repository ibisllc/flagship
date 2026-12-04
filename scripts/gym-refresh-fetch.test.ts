// gym-refresh.sh step 1: the gym worktree may belong to another clone's git (it was made from ~/flagship), so the
// script fetches every origin/* ref it resolves in the repo that owns the worktree too, not only in its own repo. Run
// 4 of the 0.5 gym otherwise rebased onto a stale origin/release/0.5.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const root = join(import.meta.dirname, "..");
const script = readFileSync(join(root, "scripts/gym-refresh.sh"), "utf8");

function fetchBlock(): string {
  const lines = script.split("\n");
  const start = lines.findIndex((l) => l.trim() === 'START="${GYM_START_REF:-origin/gym}"');
  const end = lines.findIndex((l, i) => i > start && l.includes("|| fetch_origin \"$WT\""));
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return lines.slice(start, end + 1).join("\n");
}

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main", ...args], { cwd, encoding: "utf8" }).trim();

describe("gym-refresh fetches the refs it resolves in the worktree's own repo", () => {
  it("moves a stale origin/<base> and origin/<start> in the clone that owns the worktree", () => {
    const tmp = mkdtempSync(join(tmpdir(), "gym-fetch-"));
    dirs.push(tmp);
    const origin = join(tmp, "origin.git");
    const seed = join(tmp, "seed");
    git(tmp, "init", "-q", "--bare", origin);
    git(tmp, "init", "-q", seed);
    writeFileSync(join(seed, "f"), "1");
    git(seed, "add", "f");
    git(seed, "commit", "-q", "-m", "one");
    for (const b of ["main", "gym", "release/0.5", "gym-0.5"]) git(seed, "push", "-q", origin, `HEAD:refs/heads/${b}`);
    const repo = join(tmp, "repo");
    const owner = join(tmp, "owner");
    git(tmp, "clone", "-q", origin, repo);
    git(tmp, "clone", "-q", origin, owner);
    const wt = join(tmp, "wt");
    git(owner, "worktree", "add", "-q", "--detach", wt, "origin/gym");

    writeFileSync(join(seed, "f"), "2");
    git(seed, "commit", "-q", "-am", "two");
    for (const b of ["release/0.5", "gym-0.5"]) git(seed, "push", "-q", origin, `HEAD:refs/heads/${b}`);
    const tip = git(seed, "rev-parse", "HEAD");
    expect(git(wt, "rev-parse", "origin/release/0.5")).not.toBe(tip);

    const common = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir");
    execFileSync("bash", ["-c", `set -euo pipefail\nsay() { :; }\n${fetchBlock()}`], {
      env: { ...process.env, REPO: repo, WT: wt, BASE: "origin/release/0.5", GYM_START_REF: "origin/gym-0.5", COMMON_DIR: common },
    });
    expect(git(wt, "rev-parse", "origin/release/0.5")).toBe(tip);
    expect(git(wt, "rev-parse", "origin/gym-0.5")).toBe(tip);
    expect(git(repo, "rev-parse", "origin/release/0.5")).toBe(tip);
  });
});
