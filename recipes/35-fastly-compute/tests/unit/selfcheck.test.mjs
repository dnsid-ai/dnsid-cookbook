// The deployment's prerequisite self-check (src/verifier/selfcheck.js, D-10, QS-01): confirmed, confirmed missing, or
// inconclusive, independent of any identity or trust policy; usable only with the deployment's token.
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { fakePlatform, policyStore } from "../lib/fixtures.mjs";
import { handleRequest } from "../../src/verifier/handler.js";
import deployedProfile from "../../src/verifier/profile.deployed.js";
import { SELF_CHECK_REQUESTS } from "../../src/verifier/selfcheck.js";

const TOKEN = "t".repeat(64);
const CHECKPOINT = "https://log.partners.dnsid.ai/checkpoint";

async function check({ world: options = {}, token = TOKEN, stored = TOKEN, trusted } = {}) {
  const world = fakePlatform(options);
  world.documents[CHECKPOINT] = () => new Response("log.partners.dnsid.ai\n841\nroot\n", { status: 200 });
  Object.assign(world.documents, options.overrides ?? {});
  const headers = token ? { "x-dnsid-selfcheck-token": token } : {};
  const res = await handleRequest(new Request("https://edge.example/__dnsid/selfcheck", { headers }), {
    platform: world.platform, openConfig: policyStore(trusted ? { trusted } : {}), readOriginSecret: async () => "s".repeat(40),
    readSelfCheckToken: async () => stored, clientTls: "TLSv1.3", profile: deployedProfile, log: () => {}
  });
  return { res, body: await res.json(), world };
}

describe("the deployment's prerequisite self-check", () => {
  test("dynamic backends and more than ten backend requests both work: pass, the same with a governance no identity has", async () => {
    const { res, body, world } = await check();
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("x-dnsid-selfcheck"), "pass");
    assert.deepEqual([body.dynamic_backends, body.backend_requests, body.result, body.made], ["ok", "ok", "pass", SELF_CHECK_REQUESTS]);
    assert.ok(SELF_CHECK_REQUESTS > 10, "more than a trial account allows");
    assert.equal(world.calls.backends.length, 1, "one dynamic backend, bound to the checked address");
    assert.match(world.calls.backends[0].target, /^\d+\.\d+\.\d+\.\d+:443$/);
    assert.equal(world.calls.origin.length, 0, "the origin is never called");
    assert.equal((await check({ trusted: "example-gov.example" })).body.result, "pass", "independent of the trust policy");
  });

  test("dynamic backends not enabled, or a trial account's backend-request limit: fail", async () => {
    const off = await check({ world: { backendError: new Error("Dynamic backends are not enabled for this service") } });
    assert.deepEqual([off.body.dynamic_backends, off.body.result], ["unavailable", "fail"]);
    let n = 0;
    const { body } = await check({ world: { fetchError: () => (++n > 10 ? new Error("Backend request limit exceeded for this execution") : undefined) } });
    assert.deepEqual([body.dynamic_backends, body.backend_requests, body.result, body.made], ["ok", "limited", "fail", 10]);
  });

  test("a probe that errors otherwise (the log down, a timeout, DoH failing) is inconclusive, never a pass", async () => {
    const down = await check({ world: { overrides: { [CHECKPOINT]: () => new Response("down", { status: 503 }) } } });
    assert.deepEqual([down.body.dynamic_backends, down.body.result], ["failed", "inconclusive"]);
    let n = 0;
    const doh = await check({ world: { fetchError: (url, init) => (init.backend === "doh" && ++n > 3 ? new Error("connection reset") : undefined) } });
    assert.deepEqual([doh.body.backend_requests, doh.body.result], ["failed", "inconclusive"]);
    assert.equal((await check({ world: { delay: () => new Promise(r => setTimeout(r, 4000)) } })).body.result, "inconclusive");
  });

  test("no token, a wrong token, no token stored or a short stored token: refused as no_route, nothing fetched", async () => {
    for (const options of [{ token: null }, { token: "x".repeat(64) }, { stored: null }, { token: "abc", stored: "abc" }]) {
      const { res, body, world } = await check(options);
      assert.deepEqual([res.status, body.reason, world.calls.fetches.length], [403, "no_route", 0], JSON.stringify(options));
    }
  });
});
