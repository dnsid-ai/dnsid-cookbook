// ADD-10: the ownership rule on every create and lookup answer (fixtures).

import { test } from "node:test";
import assert from "node:assert/strict";

import { createOutcome, lookupOutcome, ownerCommand } from "../../infra/ownership.mjs";

const STARTED = "Tue, 17 Nov 2026 10:00:00 GMT";
const at = offsetMs => Date.parse(STARTED) + offsetMs;

test("ADD-10: a 200 create answer records its id; a 409 is someone else's; anything else is ambiguous", () => {
  assert.deepEqual(createOutcome({ status: 200, body: { id: "prj_ours" } }), { kind: "created", id: "prj_ours" });
  assert.deepEqual(createOutcome({ status: 409, body: { error: { code: "conflict" } } }), { kind: "taken" });
  for (const answer of [{ status: 0 }, { status: 500, body: {} }, { status: 200, body: {} }, { status: 504 }]) {
    assert.deepEqual(createOutcome(answer), { kind: "ambiguous" });
  }
});

test("ADD-10: after an ambiguous create, only a project created at or after started_at that carries our marker is ours", () => {
  const marker = "a".repeat(32), mine = { devCommand: ownerCommand(marker) };
  assert.deepEqual(lookupOutcome({ status: 404 }, STARTED, marker), { kind: "none" });
  assert.deepEqual(lookupOutcome({ status: 200, body: { id: "prj_a", createdAt: at(1500), ...mine } }, STARTED, marker), { kind: "ours", id: "prj_a" });
  assert.deepEqual(lookupOutcome({ status: 200, body: { id: "prj_a", createdAt: at(0), ...mine } }, STARTED, marker), { kind: "ours", id: "prj_a" });
  assert.deepEqual(lookupOutcome({ status: 200, body: { id: "prj_b", createdAt: at(-1), ...mine } }, STARTED, marker), { kind: "not-ours", id: "prj_b" });
  // A competing create of the same name, after the start: it lacks our marker, or has another one.
  for (const devCommand of [undefined, null, ownerCommand("b".repeat(32))]) {
    assert.deepEqual(lookupOutcome({ status: 200, body: { id: "prj_c", createdAt: at(1500), devCommand } }, STARTED, marker), { kind: "not-ours", id: "prj_c" });
  }
  assert.deepEqual(lookupOutcome({ status: 200, body: { id: "prj_d", createdAt: at(1500), devCommand: ownerCommand("") } }, STARTED, undefined), { kind: "not-ours", id: "prj_d" }, "a record from before markers adopts nothing");
  assert.deepEqual(lookupOutcome({ status: 500 }, STARTED, marker), { kind: "unknown" });
  assert.deepEqual(lookupOutcome({ status: 200, body: { id: "prj_c" } }, STARTED, marker), { kind: "unknown" });
});
