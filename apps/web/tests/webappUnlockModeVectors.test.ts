// The webapp reader of test-vectors/unlock-mode (pq-suites.md §28.13, §30.7; Q01 P29c). Port of packages/protocol/tests/unlockModeVectors.test.ts.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { UnlockModeError, unlockModeEdit } from "../public/webapp/lib/unlockMode.js";

type Case = { name: string; input: any; expect: string; output?: any };
const v = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/unlock-mode/vectors.json"), "utf8")) as { cases: Case[] };

describe("unlock-mode vectors", () => {
  for (const c of v.cases) {
    it(c.name, () => {
      const run = () => unlockModeEdit(c.input.body, c.input.serverId, c.input.mode, c.input.signer);
      if (c.expect === "ok") return expect(run()).toEqual(c.output);
      expect(run).toThrow(UnlockModeError);
      try {
        run();
      } catch (e) {
        expect((e as UnlockModeError).code).toBe(c.expect);
      }
    });
  }
});
