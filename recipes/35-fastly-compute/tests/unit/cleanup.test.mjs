import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("make clean leaves hosted resources alone even with deployment state", t => {
  const dir = mkdtempSync(join(tmpdir(), "recipe-clean-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  copyFileSync(new URL("../../Makefile", import.meta.url), join(dir, "Makefile"));
  mkdirSync(join(dir, "scripts"));
  writeFileSync(join(dir, "scripts/teardown.sh"), "#!/bin/sh\nexit 42\n", { mode: 0o700 });
  const state = join(dir, ".deploy");
  mkdirSync(state);
  writeFileSync(join(state, "terraform.tfstate"), "{}");
  const output = execFileSync("make", ["clean"], { cwd: dir, encoding: "utf8", env: { PATH: process.env.PATH, HOME: dir, STATE_DIR: state } });
  assert.match(output, /unchanged.*teardown\.sh --dry-run/);
});
