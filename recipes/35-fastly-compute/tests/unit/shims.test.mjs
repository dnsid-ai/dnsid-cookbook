// The build-time shims (ADD-03): the crypto shim's SHA-256 and Ed25519 against Node's crypto as the reference, the
// Buffer shim's base64url against Node's Buffer, the AbortController polyfill, and the Ed25519 pre-verification table.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";

import * as shim from "../../src/shims/crypto.js";
import { Buffer as ShimBuffer } from "../../src/shims/buffer-global.js";
import { PolyfillAbortController, PolyfillAbortSignal, cancelPendingTimeouts, installAbortPolyfill } from "../../src/shims/abort.js";
import { verifyWithPrewarmedEd25519 } from "../../src/verifier/prewarm.js";
import { createBudget } from "../../src/verifier/budget.js";

const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const hex = s => Buffer.from(s, "hex");

// RFC 8032 section 7.1, tests 1 to 3.
const RFC8032 = [
  ["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"],
  ["3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"],
  ["fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"]
];

describe("crypto shim against Node's crypto", () => {
  const keys = der => [shim.createPublicKey({ key: der, format: "der", type: "spki" }), nodeCrypto.createPublicKey({ key: der, format: "der", type: "spki" })];

  test("SHA-256 on vectors, with multiple updates and string input; only sha256 is supported", () => {
    for (const input of ["", "abc", "a".repeat(1000), "é中", Buffer.alloc(4096, 7)]) {
      assert.equal(shim.createHash("sha256").update(input).digest("hex"), nodeCrypto.createHash("sha256").update(input).digest("hex"));
    }
    const digest = h => h.createHash("sha256").update("log.partners.dnsid.ai").update("\n").update(new Uint8Array([1, 2, 3])).digest();
    assert.ok(digest(shim).equals(digest(nodeCrypto)), "digest() returns a Buffer with equals()");
    assert.throws(() => shim.createHash("sha1"));
    assert.throws(() => shim.createHash("md5"));
  });

  test("Ed25519 RFC 8032 vectors verify, and a non-canonical S (S + L) is rejected, agreeing with Node (OpenSSL)", () => {
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    for (const [pub, msg, sig] of RFC8032) {
      const [ours, node] = keys(Buffer.concat([SPKI, hex(pub)]));
      assert.equal(shim.verify(null, hex(msg), ours, hex(sig)), true);
      assert.equal(nodeCrypto.verify(null, hex(msg), node, hex(sig)), true);
      const s = BigInt(`0x${Buffer.from(hex(sig).subarray(32)).reverse().toString("hex")}`) + L;
      const forged = Buffer.concat([hex(sig).subarray(0, 32), Buffer.from(s.toString(16).padStart(64, "0"), "hex").reverse()]);
      assert.equal(shim.verify(null, hex(msg), ours, forged), false);
      assert.equal(nodeCrypto.verify(null, hex(msg), node, forged), false);
    }
  });

  test("tampered messages, signatures and wrong keys agree with Node (all false)", () => {
    const [other] = keys(nodeCrypto.generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }));
    for (let i = 0; i < 20; i++) {
      const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("ed25519");
      const [key] = keys(publicKey.export({ format: "der", type: "spki" }));
      const message = nodeCrypto.randomBytes(1 + i * 7);
      const signature = nodeCrypto.sign(null, message, privateKey);
      assert.equal(shim.verify(null, message, key, signature), true);
      assert.equal(shim.verify(null, message, other, signature), false);
      const badMessage = Buffer.from(message); badMessage[0] ^= 1;
      const badSignature = Buffer.from(signature); badSignature[i % 64] ^= 0x10;
      for (const [m, s] of [[badMessage, signature], [message, badSignature]]) {
        assert.equal(shim.verify(null, m, key, s), false);
        assert.equal(nodeCrypto.verify(null, m, publicKey, s), false);
      }
      assert.equal(shim.verify(null, message, key, signature.subarray(0, 63)), false);
    }
  });

  test("createPublicKey accepts only a raw Ed25519 SPKI; everything else the log package doesn't use throws", () => {
    const { publicKey } = nodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    assert.throws(() => shim.createPublicKey({ key: publicKey.export({ format: "der", type: "spki" }), format: "der", type: "spki" }));
    assert.throws(() => shim.createPublicKey({ key: "-----BEGIN PUBLIC KEY-----", format: "pem" }));
    assert.throws(() => shim.verify("sha256", Buffer.alloc(1), {}, Buffer.alloc(64)));
    assert.throws(() => shim.randomBytes(8));
    assert.throws(() => shim.sign(null, Buffer.alloc(1), {}));
  });
});

describe("Ed25519 pre-verification with Web Crypto", () => {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync("ed25519");
  const der = publicKey.export({ format: "der", type: "spki" });
  const message = Buffer.from("checkpoint body\n");
  const good = nodeCrypto.sign(null, message, privateKey);
  const bad = Buffer.from(good); bad[5] ^= 1;
  const check = sig => shim.verify(null, message, shim.createPublicKey({ key: der, format: "der", type: "spki" }), sig);
  const prewarmed = (verifyOnce, options = {}) => {
    const budget = createBudget({ budgetMs: options.budgetMs ?? 2500 });
    return verifyWithPrewarmedEd25519(verifyOnce, { budget, ...options }).finally(() => budget.dispose());
  };
  const idle = () => {
    assert.equal(shim.ed25519Hooks.turn, null, "the turn is released");
    assert.equal(shim.ed25519Hooks.orphans, 0);
  };

  test("the authoritative pass answers from Web Crypto's results, true and false alike", async () => {
    const seen = [];
    const result = await prewarmed(async pass => { seen.push([pass, check(good), check(bad)]); return seen.at(-1).slice(1); });
    assert.deepEqual(result, [true, false]);
    assert.deepEqual(seen[0], ["rehearsal", true, true], "the rehearsal answers valid to reach every check, and is discarded");
    assert.deepEqual(seen[1], ["authoritative", true, false]);
    idle();
  });

  test("a check the rehearsal didn't reach is verified in JavaScript", async () => {
    const before = shim.ed25519Hooks.stats.inJavaScript;
    assert.equal(await prewarmed(async pass => (pass === "authoritative" ? check(bad) : true)), false);
    assert.equal(shim.ed25519Hooks.stats.inJavaScript, before + 1);
  });

  test("a table answer comes only from a real verification of the exact bytes", async () => {
    // A Web Crypto that answers true for everything still can't make a forged signature pass: the table is filled
    // with whatever the platform's verification says, so this test pins down that the platform is the authority.
    const lying = { importKey: async () => ({}), verify: async () => true };
    assert.equal(await prewarmed(async () => check(bad), { subtle: lying }), true);
    assert.equal(await prewarmed(async () => check(bad)), false);
  });

  test("a rehearsal that throws doesn't stop the authoritative pass, whose own errors propagate", async () => {
    const result = await prewarmed(async pass => {
      check(good);
      if (pass === "rehearsal") throw new Error("rehearsal outcome is ignored");
      return "decided";
    });
    assert.equal(result, "decided");
    await assert.rejects(prewarmed(async pass => { if (pass === "authoritative") throw new Error("denied"); }), /denied/);
  });

  test("overlapping verifications take turns: the second waits, and each pass is answered only for its own verification", async () => {
    const log = [];
    const second = () => prewarmed(async pass => { log.push(["second", pass, shim.ed25519Hooks.turn.id, check(bad)]); return "second"; });
    let started;
    const first = prewarmed(async pass => {
      log.push(["first", pass, shim.ed25519Hooks.turn.id, check(good)]);
      await new Promise(resolve => setTimeout(resolve, 20));
      return "first";
    }, { onRehearsalDone: () => { started = second(); } });
    assert.equal(await first, "first");
    assert.equal(await started, "second");
    assert.deepEqual(log.map(([who, pass, , answer]) => [who, pass, answer]), [
      ["first", "rehearsal", true], ["first", "authoritative", true], ["second", "rehearsal", true], ["second", "authoritative", false]
    ], "the second starts only once the first has finished; its forged signature is refused");
    assert.notEqual(log[0][2], log[2][2]);
    idle();
  });

  test("the turn is released on every exit: a result, an error, a rejection, an abort, a timeout", async () => {
    const hung = [];
    const hang = () => new Promise(resolve => hung.push(resolve));
    const exits = [
      async () => "result",
      async pass => { if (pass === "authoritative") throw new Error("error"); },
      pass => (pass === "authoritative" ? Promise.reject(new Error("rejection")) : undefined),
      async pass => { if (pass === "authoritative") throw Object.assign(new Error("aborted"), { name: "AbortError" }); },
      pass => (pass === "authoritative" ? hang() : undefined)
    ];
    for (const verifyOnce of exits) {
      await prewarmed(verifyOnce, { budgetMs: 50 }).catch(() => {});
      assert.equal(shim.ed25519Hooks.turn, null, "the turn is released");
    }
    for (const resolve of hung.splice(0)) resolve();
    await new Promise(resolve => setImmediate(resolve));
    await assert.rejects(prewarmed(() => hang(), { budgetMs: 50 }), /verification_timeout/, "a pass that never ends is refused at the deadline");
    for (const resolve of hung.splice(0)) resolve();
    await new Promise(resolve => setImmediate(resolve));
    idle();
  });

  test("a verification still waiting at its deadline is refused, never allowed; a stuck holder keeps nobody past their deadline", async () => {
    let unstick;
    const stuck = prewarmed(pass => (pass === "authoritative" ? new Promise(resolve => { unstick = resolve; }) : undefined), { budgetMs: 300 }).catch(error => error);
    const t0 = Date.now();
    await assert.rejects(prewarmed(async () => true, { budgetMs: 60 }), /verification_timeout: the deadline passed waiting/);
    assert.ok(Date.now() - t0 < 250, "refused at its own deadline, not the holder's");
    assert.match(String(await stuck), /verification_timeout/);
    // The stuck pass is an orphan now: the next verification waits for it until its own deadline, and is refused.
    assert.equal(shim.ed25519Hooks.orphans, 1);
    await assert.rejects(prewarmed(async () => true, { budgetMs: 50 }), /verification_timeout/);
    unstick();
    await new Promise(resolve => setImmediate(resolve));
    idle();
    assert.equal(await prewarmed(async () => "next"), "next", "once it ends, the next verification runs");
  });

  test("a pass still running at the hold limit is abandoned: the next verification proceeds, and the late finish changes nothing", async () => {
    const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
    // An orphan (refused at its 50 ms deadline, its pass still running) keeps the next one waiting only until the limit.
    let unstick;
    const stuck = prewarmed(pass => (pass === "authoritative" ? new Promise(resolve => { unstick = resolve; }) : undefined), { budgetMs: 50, holdLimitMs: 200 }).catch(error => error);
    assert.match(String(await stuck), /verification_timeout/);
    assert.equal(shim.ed25519Hooks.orphans, 1);
    const generation = shim.ed25519Hooks.generation;
    const t0 = Date.now();
    const seen = [];
    const next = await prewarmed(async pass => {
      if (pass === "rehearsal") {
        // The abandoned pass finishes now, and asks the shim about a forged signature on its way out.
        unstick();
        await sleep(0);
        check(bad);
      }
      seen.push([pass, shim.ed25519Hooks.turn.generation]);
      return check(bad);
    }, { budgetMs: 1000 });
    assert.equal(next, false, "the forged signature is still refused in the next verification");
    assert.ok(Date.now() - t0 >= 100, "it waited for the hold limit");
    assert.deepEqual(seen, [["rehearsal", generation + 2], ["authoritative", generation + 2]], "abandoned (one generation), then its own turn (another)");
    idle();

    // A turn still held at the limit (its deadline later than the limit): its request is refused then, the next
    // verification runs at once, and a release or a result arriving late from the abandoned one touches nothing.
    let finish;
    const held = prewarmed(pass => (pass === "authoritative" ? new Promise(resolve => { finish = resolve; }) : undefined), { budgetMs: 2000, holdLimitMs: 100 });
    await assert.rejects(held, /verification_timeout: held the Ed25519 hooks past the 100 ms limit: abandoned/);
    idle();
    let during;
    assert.equal(await prewarmed(async pass => {
      if (pass === "authoritative") { finish("allowed"); await sleep(0); during = shim.ed25519Hooks.turn?.pass; }
      return check(good);
    }), true);
    assert.equal(during, "authoritative", "the late result didn't release the next verification's turn");
    idle();
  });

  test("cancellation by the budget's abort signal and by its timeout both release the hooks", async () => {
    const budget = createBudget({ budgetMs: 50 });
    const aborted = () => new Promise((_, reject) => {
      if (budget.signal.aborted) reject(budget.signal.reason);
      budget.signal.addEventListener("abort", () => reject(budget.signal.reason));
    });
    await assert.rejects(verifyWithPrewarmedEd25519(aborted, { budget }), /verification_timeout/);
    budget.dispose();
    idle();
    const ignoring = createBudget({ budgetMs: 50 });
    await assert.rejects(verifyWithPrewarmedEd25519(() => new Promise(() => {}), { budget: ignoring, holdLimitMs: 150 }), /verification_timeout/);
    ignoring.dispose();
    assert.equal(shim.ed25519Hooks.turn, null, "the turn is released at the deadline");
    assert.equal(shim.ed25519Hooks.orphans, 2, "its two passes, which never end, hold the hooks until the limit");
    await new Promise(resolve => setTimeout(resolve, 150));
    idle();
    assert.equal(await prewarmed(async () => "next"), "next");
  });

  test("any unexpected state in the shim refuses the verification, whatever the caller makes of the answer", async () => {
    // [the pass, what goes wrong in it]: a recorder and a table both installed (in either pass), the table gone, an
    // answer asked for in no pass, an orphaned pass asking while this verification holds the turn, a turn of another
    // generation.
    const states = [
      ["rehearsal", turn => { turn.results = new Map(); }],
      ["authoritative", turn => { turn.record = () => true; }],
      ["authoritative", turn => { turn.results = null; }],
      ["authoritative", turn => { turn.pass = "between passes"; }],
      ["authoritative", () => { shim.ed25519Hooks.orphans++; }],
      ["authoritative", turn => { turn.generation--; }]
    ];
    for (const [when, corrupt] of states) {
      const orphans = shim.ed25519Hooks.orphans;
      await assert.rejects(prewarmed(async pass => {
        const turn = shim.ed25519Hooks.turn;
        const generation = turn.generation;
        if (pass === when) corrupt(turn);
        try { check(good); } catch { /* a caller that swallows the throw */ }
        shim.ed25519Hooks.orphans = orphans;
        turn.generation = generation;
        return "allowed";
      }), /internal_error: Ed25519 hooks/);
      idle();
    }
  });
});

describe("the SDK paths that reach the crypto shim (docs/security-model.md)", () => {
  test("the installed SDK is the version the audit names; another version means the audit must be redone", () => {
    const audited = readFileSync(new URL("../../docs/security-model.md", import.meta.url), "utf8").match(/audit of the SDK paths that reach the shim, SDK (\d+\.\d+\.\d+)/)?.[1];
    assert.ok(audited, "docs/security-model.md names the audited SDK version");
    const installed = readdirSync(new URL("../../node_modules/@dnsid-ai/", import.meta.url)).sort();
    assert.deepEqual(installed, ["http-signatures", "jose", "log-c2sp-tlog", "protocol", "registry", "sdk", "transport", "web-bot-auth"], "the audit covers these eight packages");
    for (const name of installed) {
      const { version } = JSON.parse(readFileSync(new URL(`../../node_modules/@dnsid-ai/${name}/package.json`, import.meta.url), "utf8"));
      assert.equal(version, audited, `@dnsid-ai/${name} ${version} isn't the audited ${audited}: redo the audit in docs/security-model.md`);
    }
  });
});

describe("Buffer shim", () => {
  test("base64url round trips and agrees with Node; invalid base64url yields no bytes; other encodings are untouched", () => {
    for (let i = 0; i < 50; i++) {
      const bytes = nodeCrypto.randomBytes(i);
      const encoded = Buffer.from(bytes).toString("base64url");
      assert.equal(ShimBuffer.from(bytes).toString("base64url"), encoded);
      assert.ok(ShimBuffer.from(encoded, "base64url").equals(bytes));
      assert.equal(ShimBuffer.byteLength(encoded, "base64url"), i);
    }
    assert.equal(ShimBuffer.from("not+base64url/", "base64url").length, 0);
    assert.equal(ShimBuffer.from("68656c6c6f", "hex").toString("utf8"), "hello");
    assert.equal(ShimBuffer.from("aGVsbG8=", "base64").toString(), "hello");
    assert.equal(ShimBuffer.from([0, 0, 0, 0, 0, 0, 1, 2]).readBigUInt64BE(), 258n);
  });
});

describe("AbortController polyfill", () => {
  test("abort fires listeners once, sets reason, and throwIfAborted throws it; removed listeners don't fire; the default reason is an AbortError", () => {
    const controller = new PolyfillAbortController();
    let calls = 0;
    const removed = () => { calls += 100; };
    controller.signal.addEventListener("abort", () => calls++);
    controller.signal.addEventListener("abort", () => calls++, { once: true });
    controller.signal.addEventListener("abort", removed);
    controller.signal.removeEventListener("abort", removed);
    const reason = new Error("why");
    controller.abort(reason);
    controller.abort(new Error("again"));
    assert.deepEqual([calls, controller.signal.aborted, controller.signal.reason], [2, true, reason]);
    assert.throws(() => controller.signal.throwIfAborted(), /why/);
    const plain = new PolyfillAbortController();
    plain.abort();
    assert.equal(plain.signal.reason.name, "AbortError");
  });

  test("AbortSignal.any follows the first signal to abort; the polyfill installs only where the runtime has none", () => {
    const [a, b] = [new PolyfillAbortController(), new PolyfillAbortController()];
    const any = PolyfillAbortSignal.any([a.signal, b.signal]);
    assert.equal(any.aborted, false);
    b.abort("b");
    assert.deepEqual([any.aborted, any.reason], [true, "b"]);
    assert.equal(PolyfillAbortSignal.any([PolyfillAbortSignal.abort("x")]).reason, "x");
    assert.equal(installAbortPolyfill({ AbortController, AbortSignal }), false);
    const bare = {};
    assert.equal(installAbortPolyfill(bare), true);
    assert.equal(bare.AbortController, PolyfillAbortController);
  });

  test("AbortSignal.timeout aborts with a TimeoutError, and cancelPendingTimeouts clears what is left", async () => {
    const signal = PolyfillAbortSignal.timeout(10);
    await new Promise(r => setTimeout(r, 30));
    assert.deepEqual([signal.aborted, signal.reason.name], [true, "TimeoutError"]);
    const later = PolyfillAbortSignal.timeout(20);
    cancelPendingTimeouts();
    await new Promise(r => setTimeout(r, 40));
    assert.equal(later.aborted, false);
  });
});
