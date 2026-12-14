// Ed25519 for the log package, at Web Crypto speed. @dnsid-ai/log-c2sp-tlog verifies checkpoint, witness and
// stream-bundle signatures with Node's synchronous `crypto.verify`; on Compute that runs in the JavaScript shim, about
// 9 ms of CPU each, and a verification needs six of them against a 50 ms CPU limit. Web Crypto's Ed25519 is about a
// hundred times faster but asynchronous, so it can't stand in for a synchronous call directly.
//
// So a verification runs twice. The rehearsal pass records every (key, message, signature) the log package asks the
// shim to verify, answering "valid" so that it reaches them all; nothing it decides is used, and it has its own
// registry and checkpoint store. Each recorded triple is then verified with Web Crypto, and the authoritative pass
// runs with that table of real results: the shim answers from it, and verifies anything not in it in JavaScript. The
// fetched evidence is reused between the passes (the transport keeps it for the request), so the rehearsal costs no
// backend requests of its own unless its answers lead it somewhere the real pass doesn't go.
//
// The hooks are one module-level object, so one verification holds them at a time: a verification that starts while
// another holds the turn waits for it, until its own deadline (then it is refused). Each pass is bounded by the
// deadline and the turn is released in `finally`, so a stuck pass can't hold it past its deadline; a pass still
// running after that (an orphan) keeps the next verification waiting until it ends, or until the hold limit
// (HOOK_HOLD_LIMIT_MS, from when it took the turn). Then it is abandoned: its request was refused, the hooks go to the
// next verification, and the generation moves on. Each turn carries its generation; the shim answers only the turn of
// the current generation (../shims/crypto.js), a pass of an abandoned one is refused if it returns, and its release
// releases nothing.
//
// Why the rehearsal's "valid" answers can't reach the authoritative pass rests on an audit of the pinned SDK
// (docs/security-model.md, "The Ed25519 hooks"), which holds for that version only.
import { ed25519Hooks, tableKey } from "../shims/crypto.js";
import { deny } from "./errors.js";
import { HOOK_HOLD_LIMIT_MS } from "./limits.js";

/** The DNSid SDK version, and its packages, audited for this two-pass design; tests/unit/evidence.test.mjs fails on any other. */
export const AUDITED_SDK = Object.freeze({
  version: "0.37.0",
  packages: Object.freeze(["sdk", "log-c2sp-tlog", "protocol", "http-signatures", "jose", "registry", "transport", "web-bot-auth"].map(n => `@dnsid-ai/${n}`))
});

let nextId = 1;
/** Verifications waiting for the turn, in arrival order. */
const waiting = [];

/** Hands the turn to the next waiting verification, when nobody holds it and no orphaned pass is still running. */
function handOn() {
  if (ed25519Hooks.turn || ed25519Hooks.orphans > 0) return;
  const next = waiting.shift();
  if (!next) return;
  clearTimeout(next.timer);
  const turn = { id: nextId++, generation: ++ed25519Hooks.generation, pass: "starting", record: null, results: null, violation: null,
    orphans: 0, released: false, abandoned: false, holdLimitMs: next.holdLimitMs };
  turn.gone = new Promise((_, reject) => { turn.abandon = reject; });
  turn.gone.catch(() => {});
  turn.holdTimer = setTimeout(() => abandon(turn), next.holdLimitMs);
  ed25519Hooks.turn = turn;
  next.resolve(turn);
}

/** The hold limit passed: what of the turn still runs is abandoned, its request refused, and the hooks handed on. */
function abandon(turn) {
  turn.abandoned = true;
  ed25519Hooks.orphans -= turn.orphans;
  if (ed25519Hooks.turn === turn) ed25519Hooks.turn = null;
  ed25519Hooks.generation++;
  turn.reason = deny("verification_timeout", `held the Ed25519 hooks past the ${turn.holdLimitMs} ms limit: abandoned`);
  turn.abandon(turn.reason);
  handOn();
}

/** The hold ends once the turn is released and none of its passes still runs. */
function settle(turn) {
  if (turn.released && turn.orphans === 0) clearTimeout(turn.holdTimer);
}

/** Waits for the turn until the budget's deadline; refuses at the deadline, never allows. */
function takeTurn(budget, holdLimitMs) {
  return new Promise((resolve, reject) => {
    const waiter = { resolve, holdLimitMs, timer: undefined };
    waiter.timer = setTimeout(() => {
      waiting.splice(waiting.indexOf(waiter), 1);
      reject(deny("verification_timeout", "the deadline passed waiting for another verification to finish"));
    }, budget.remaining());
    waiting.push(waiter);
    handOn();
  });
}

/**
 * Runs one pass, bounded by the deadline and by the turn's abandonment. A pass still running then is counted as an
 * orphan until it ends (no longer once its turn is abandoned).
 */
function bounded(budget, turn, pass) {
  const running = Promise.resolve().then(pass);
  let settled = false;
  running.then(() => { settled = true; }, () => { settled = true; });
  return Promise.race([budget.race(running), turn.gone]).catch(error => {
    if (!settled && !turn.abandoned) {
      turn.orphans++;
      ed25519Hooks.orphans++;
      const ended = () => {
        turn.orphans--;
        if (!turn.abandoned) ed25519Hooks.orphans--;
        settle(turn);
        handOn();
      };
      running.then(ended, ended);
    }
    throw error;
  });
}

/** Refuses a turn whose hooks were tampered with, or that no longer holds them (abandoned: another generation). */
function refuseIfViolated(turn) {
  if (turn.violation) throw deny("internal_error", `Ed25519 hooks: ${turn.violation}`);
  if (turn.abandoned || turn.generation !== ed25519Hooks.generation) throw turn.reason ?? deny("verification_timeout", "the Ed25519 hooks are of another generation");
}

async function webCryptoVerify(subtle, key, message, signature) {
  try {
    const publicKey = await subtle.importKey("raw", key, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, publicKey, signature, message);
  } catch {
    return undefined;   // not decided here: the shim verifies it in JavaScript
  }
}

/**
 * Takes the turn, runs `verifyOnce` as a rehearsal, verifies what it recorded with Web Crypto, then runs it for real
 * and returns that result. `verifyOnce(pass)` must build every verification object afresh for each pass. Everything
 * is bounded by `budget`'s deadline.
 */
export async function verifyWithPrewarmedEd25519(verifyOnce, { budget, subtle = crypto.subtle, onRehearsalDone, holdLimitMs = HOOK_HOLD_LIMIT_MS }) {
  const turn = await takeTurn(budget, holdLimitMs);
  try {
    const recorded = new Map();
    turn.pass = "rehearsal";
    turn.record = (key, message, signature) => {
      recorded.set(tableKey(key, message, signature), { key, message, signature });
      return true;
    };
    try {
      await bounded(budget, turn, () => verifyOnce("rehearsal"));
    } catch {
      // A rehearsal's outcome means nothing: only what it recorded is used.
    } finally {
      turn.record = null;
      turn.pass = "between passes";
    }
    refuseIfViolated(turn);
    onRehearsalDone?.();

    const results = new Map();
    for (const [id, { key, message, signature }] of recorded) {
      const valid = await Promise.race([budget.race(webCryptoVerify(subtle, key, message, signature)), turn.gone]);
      if (valid !== undefined) results.set(id, valid);
    }
    refuseIfViolated(turn);
    if (turn.record || ed25519Hooks.turn !== turn) throw deny("internal_error", "Ed25519 hooks: a recorder is installed as the authoritative pass starts");
    turn.results = results;
    turn.pass = "authoritative";
    let result;
    try {
      result = await bounded(budget, turn, () => verifyOnce("authoritative"));
    } catch (error) {
      refuseIfViolated(turn);
      throw error;
    }
    refuseIfViolated(turn);
    return result;
  } finally {
    turn.record = null;
    turn.results = null;
    turn.pass = "done";
    turn.released = true;
    if (ed25519Hooks.turn === turn && turn.generation === ed25519Hooks.generation) ed25519Hooks.turn = null;
    settle(turn);
    handOn();
  }
}
