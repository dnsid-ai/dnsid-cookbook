// The evidence transport: destinations limited and connection-bound, every resolved address
// checked, the validated address the one connected to, redirects refused, responses bounded, and the request's
// backend-request and dynamic-backend caps. Each of the five C2SP guarantees the transport declares has a test here
// that fails if its behavior is removed.
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { dohAnswer, fakePlatform } from "../lib/fixtures.mjs";
import { createBudget } from "../../src/verifier/budget.js";
import { copyBytes, copyDohAnswer, createEvidenceTransport } from "../../src/verifier/transport.js";
import deployedProfile from "../../src/verifier/profile.deployed.js";
import { MAX_BACKEND_REQUESTS, MAX_DYNAMIC_BACKENDS } from "../../src/verifier/limits.js";

const DOC = "https://docs.example/.well-known/jwks.json";
const LOG = "https://log.partners.dnsid.ai/streams/agent.example?format=bundle";

// Unless told otherwise, DOC is published and every host resolves to a public address.
function setup(worldOptions = {}, { budgetMs = 2500, limits, profile = deployedProfile } = {}) {
  const world = fakePlatform({ documents: { [DOC]: { keys: [] } }, ...worldOptions });
  const budget = createBudget({ budgetMs });
  const transport = createEvidenceTransport({ platform: world.platform, budget, profile, limits });
  return { world, budget, transport };
}

// Resolvers: a fixed answer to the A query (others default), and no A record with the given AAAA answer.
const NO_ANSWER = { Status: 0, AD: false, Answer: [] };
const onA = answer => (name, type) => type === "A" ? answer(name) : undefined;
const aaaaOnly = address => (name, type) => type === "A" ? NO_ANSWER : type === "AAAA" ? dohAnswer(name, "AAAA", [address]) : undefined;

const fetchLog = (transport, url = LOG, maxBytes = 1024, options = {}) =>
  transport.resourceFetcher.fetchBounded(url, maxBytes, { timeoutMs: 1000, ...options });

const evidenceFetches = world => world.calls.fetches.filter(f => typeof f.backend === "object");

async function rejectsWith(promise, reason) {
  await assert.rejects(promise, error => {
    assert.equal(error.reason, reason, `expected ${reason}, got ${error.reason ?? error}`);
    return true;
  });
}

describe("destinations (httpsOnly)", () => {
  const cases = {
    "plain HTTP": "http://docs.example/jwks.json", "an IPv4 literal": "https://93.184.215.14/jwks.json",
    "an IPv6 literal": "https://[2606:4700::1111]/jwks.json", "localhost": "https://localhost/jwks.json",
    "a subdomain of localhost": "https://evil.localhost/jwks.json", "a single-label name": "https://intranet/jwks.json",
    "a port other than 443": "https://docs.example:8443/jwks.json", "credentials in the URL": "https://user:pw@docs.example/jwks.json",
    "a numeric top-level label": "https://docs.123/jwks.json"
  };
  for (const [name, url] of Object.entries(cases)) {
    test(`${name} is refused before any request`, async () => {
      const { world, transport } = setup({ documents: { [url]: { keys: [] } } });
      await rejectsWith(transport.jsonFetcher(url), "destination_not_allowed");
      assert.deepEqual([world.calls.fetches.length, world.calls.backends.length], [0, 0]);
    });
  }
  test("an explicit :443 is the same destination, and the SDK's allowedHost is enforced", async () => {
    const { transport } = setup({ documents: { [DOC]: { keys: [] }, "https://docs.example/jwks.json": { keys: [] } } });
    assert.deepEqual((await transport.jsonFetcher("https://docs.example:443/jwks.json")).data, { keys: [] });
    await rejectsWith(transport.jsonFetcher(DOC, { allowedHost: "other.example" }), "destination_not_allowed");
    assert.ok(await transport.jsonFetcher(DOC, { allowedHost: "example", domainBoundary: true }));
  });
});

describe("resolved addresses (validatesAllResolvedAddresses)", () => {
  // IPv4 lists are A answers; an IPv6 address is the only AAAA answer, with no A record.
  const unsafe = {
    loopback: ["127.0.0.1"], "RFC 1918": ["10.1.2.3"], "RFC 1918 (172.16/12)": ["172.20.0.5"],
    "RFC 1918 (192.168/16)": ["192.168.1.1"], "link-local (cloud metadata)": ["169.254.169.254"], CGNAT: ["100.64.0.1"],
    "this network": ["0.0.0.0"], multicast: ["224.0.0.1"], reserved: ["240.0.0.1"], documentation: ["192.0.2.10"],
    benchmarking: ["198.18.0.1"], "mixed public and private": ["93.184.215.14", "10.0.0.1"],
    "private listed first": ["10.0.0.1", "93.184.215.14"], "a malformed address": ["010.0.0.1"],
    "IPv6 loopback": "::1", "IPv6 unique local": "fd00::1", "IPv6 link-local": "fe80::1", "IPv6 site-local": "fec0::1",
    "IPv4-mapped private": "::ffff:10.0.0.1", "IPv4-mapped loopback": "::ffff:127.0.0.1", "IPv4-compatible private": "::192.168.0.1",
    "NAT64 with a private IPv4": "64:ff9b::a00:1", "NAT64 local use": "64:ff9b:1::1", "6to4": "2002:c000:0204::1",
    Teredo: "2001:0:4136:e378:8000:63bf:3fff:fdd2", "IPv6 documentation": "2001:db8::1", "IPv6 multicast": "ff02::1"
  };
  for (const [name, answer] of Object.entries(unsafe)) {
    test(`${name} is refused`, async () => {
      const { world, transport } = setup(Array.isArray(answer) ? { addresses: { "docs.example": answer } } : { doh: aaaaOnly(answer) });
      await rejectsWith(transport.jsonFetcher(DOC), "unsafe_destination");
      assert.equal(world.calls.backends.length, 0, "no backend is registered for an unsafe destination");
    });
  }
  for (const [name, address] of [["a public AAAA-only host", "2606:4700::6810:84e5"], ["NAT64 with a public IPv4", "64:ff9b::5db8:d70e"]]) {
    test(`${name} is accepted, and connected to in brackets`, async () => {
      const { world, transport } = setup({ doh: aaaaOnly(address) });
      await transport.jsonFetcher(DOC);
      assert.equal(world.calls.backends[0].target, `[${address}]:443`);
    });
  }
  const outcomes = [
    ["a CNAME to a private name", "unsafe_destination",
      name => dohAnswer("internal-corp.example", "A", ["10.9.8.7"], { extra: [{ name, type: 5, TTL: 60, data: "internal-corp.example." }] })],
    ["a host with no address", "evidence_unavailable", () => NO_ANSWER],
    ["a DNSSEC failure resolving the host", "dnssec_failed", () => ({ Status: 2, AD: false, Comment: ["EDE(6): DNSSEC Bogus"] })]
  ];
  for (const [name, reason, answer] of outcomes) {
    test(`${name} is ${reason}`, () => rejectsWith(setup({ doh: onA(answer) }).transport.jsonFetcher(DOC), reason));
  }
});

describe("the connection is bound to the validated address (connectsToValidatedAddress)", () => {
  test("the backend's target is the validated literal, with the name for SNI, the certificate and Host", async () => {
    const { world, transport } = setup({ addresses: { "docs.example": ["93.184.215.14", "151.101.1.57"] } });
    await transport.jsonFetcher(DOC);
    const [backend] = world.calls.backends;
    const expected = { target: "93.184.215.14:443", sniHostname: "docs.example", certificateHostname: "docs.example",
      hostOverride: "docs.example", useSSL: true, connectTimeout: 1000, firstByteTimeout: 2000, betweenBytesTimeout: 1000 };
    for (const [key, value] of Object.entries(expected)) assert.equal(backend[key], value, key);
    assert.match(backend.name, /^ev-[0-9a-f]{16}$/);
    assert.equal(world.calls.fetches.at(-1).backend.config, backend, "the fetch goes through that backend");
  });
  test("a rebinding resolver (public first, private next) never yields a connection to the private address", async () => {
    // Also proves one backend per host and address in a request.
    let answers = 0;
    const { world, transport } = setup({
      addresses: { "docs.example": () => (answers++ === 0 ? ["93.184.215.14"] : ["127.0.0.1"]) },
      documents: { [DOC]: { keys: [] }, "https://docs.example/other.json": { keys: [] } }
    });
    await transport.jsonFetcher(DOC);
    await transport.jsonFetcher("https://docs.example/other.json");
    assert.deepEqual(world.calls.backends.map(b => b.target), ["93.184.215.14:443"]);
    assert.equal(transport.counters.dynamicBackends, 1);
    assert.ok(evidenceFetches(world).every(f => f.backend.config.target === "93.184.215.14:443"));
  });
  test("the deployed profile has no private host or extra CA; the local build's named private hosts are all private, or refused", async () => {
    const { privateAddressHosts, evidencePort, evidenceCaCertificate, allowInsecureDownstream } = deployedProfile;
    assert.deepEqual({ privateAddressHosts, evidencePort, evidenceCaCertificate, allowInsecureDownstream },
      { privateAddressHosts: [], evidencePort: 443, evidenceCaCertificate: undefined, allowInsecureDownstream: false });
    const local = { ...deployedProfile, privateAddressHosts: [".test"] };
    const url = "https://agent.test/k.json";
    const fetchWith = (list, profile) => setup({ addresses: { "agent.test": list }, documents: { [url]: { keys: [] } } }, { profile }).transport.jsonFetcher(url);
    assert.ok(await fetchWith(["127.0.0.1"], local));
    await rejectsWith(fetchWith(["127.0.0.1", "93.184.215.14"], local), "unsafe_destination");
    await rejectsWith(fetchWith(["169.254.1.1"], local), "unsafe_destination");
    await rejectsWith(fetchWith(["127.0.0.1"], deployedProfile), "unsafe_destination");
  });
});

describe("redirects (rejectsRedirects)", () => {
  for (const status of [301, 302, 303, 307, 308]) {
    test(`a ${status} is returned to the transport, not followed, and refused by both fetchers`, async () => {
      const redirect = () => new Response(null, { status, headers: { location: "https://169.254.169.254/latest/meta-data" } });
      const { world, transport } = setup({ documents: { [DOC]: redirect, [LOG]: redirect } });
      await rejectsWith(transport.jsonFetcher(DOC), "redirect_refused");
      assert.equal(evidenceFetches(world).length, 1, "no second request");
      await rejectsWith(fetchLog(transport), "redirect_refused");
      assert.equal(evidenceFetches(world).length, 2, "no second request");
    });
  }
});

describe("bounded responses (boundsResponseDuringRead)", () => {
  test("a declared Content-Length over the cap is refused without reading", async () => {
    const { transport } = setup({ documents: { [DOC]: () => new Response("x".repeat(10), { headers: { "content-length": String(2 * 1024 * 1024) } }) } });
    await rejectsWith(transport.jsonFetcher(DOC), "response_too_large");
  });
  test("a streamed body over the cap is cancelled while reading", async () => {
    let cancelled = false, pulled = 0;
    const stream = new ReadableStream({ pull(c) { pulled++; c.enqueue(new Uint8Array(64 * 1024)); }, cancel() { cancelled = true; } });
    const { transport } = setup({ documents: { [DOC]: () => new Response(stream) } });
    await rejectsWith(transport.jsonFetcher(DOC), "response_too_large");
    assert.ok(cancelled, "the body is cancelled at the cap");
    assert.ok(pulled <= 20, `stopped reading at the cap (${pulled} chunks)`);
  });
  test("a log response is capped at 2 MiB whatever the SDK asks for, and at the SDK's cap when smaller", async () => {
    const big = setup({ documents: { [LOG]: () => new Response(new Uint8Array(2 * 1024 * 1024 + 1)) } });
    await rejectsWith(fetchLog(big.transport, LOG, 16 * 1024 * 1024), "response_too_large");
    const small = setup({ documents: { [LOG]: () => new Response(new Uint8Array(2048)) } });
    await rejectsWith(fetchLog(small.transport, LOG, 1024), "response_too_large");
  });
  test("the total across a request is capped", async () => {
    const docs = Object.fromEntries([0, 1].map(i => [`https://docs.example/${i}.json`, () => new Response(new Uint8Array(600 * 1024))]));
    const { transport } = setup({ documents: docs }, { limits: { totalBytes: 1024 * 1024 } });
    await assert.rejects(transport.jsonFetcher("https://docs.example/0.json"));   // not JSON, but read in full
    await rejectsWith(transport.jsonFetcher("https://docs.example/1.json"), "response_too_large");
  });
});

describe("the request's caps", () => {
  test(`a verification needing backend request ${MAX_BACKEND_REQUESTS + 1} is denied`, async () => {
    const { transport } = setup({ documents: Object.fromEntries(Array.from({ length: MAX_BACKEND_REQUESTS }, (_, i) => [`https://docs.example/${i}.json`, { i }])) });
    let made = 0;
    const run = async () => { for (let i = 0; i < MAX_BACKEND_REQUESTS; i++, made++) await transport.jsonFetcher(`https://docs.example/${i}.json`); };
    await rejectsWith(run(), "evidence_budget");
    assert.equal(transport.counters.backendRequests, MAX_BACKEND_REQUESTS);
    assert.equal(made, MAX_BACKEND_REQUESTS - 1, "one DoH query plus 23 documents fill the 24");
  });
  test(`a ${MAX_DYNAMIC_BACKENDS + 1}th dynamic backend is refused`, async () => {
    const url = i => `https://host${i}.example/k.json`;
    const { world, transport } = setup({ documents: Object.fromEntries(Array.from({ length: MAX_DYNAMIC_BACKENDS + 1 }, (_, i) => [url(i), { i }])) });
    for (let i = 0; i < MAX_DYNAMIC_BACKENDS; i++) await transport.jsonFetcher(url(i));
    await rejectsWith(transport.jsonFetcher(url(MAX_DYNAMIC_BACKENDS)), "evidence_budget");
    assert.equal(world.calls.backends.length, MAX_DYNAMIC_BACKENDS);
  });
  test("a slow fetch is abandoned at the budget's deadline", async () => {
    const started = Date.now();
    const delay = (_, init) => init.backend !== "doh" ? new Promise(r => setTimeout(r, 1000)) : undefined;
    await rejectsWith(setup({ delay }, { budgetMs: 100 }).transport.jsonFetcher(DOC), "verification_timeout");
    assert.ok(Date.now() - started < 600);
    const log = setup({ delay, documents: { [LOG]: () => new Response("x") } });
    await rejectsWith(fetchLog(log.transport, LOG, 1024, { timeoutMs: 50 }), "verification_timeout");   // the SDK's own shorter timeout
    const aborted = setup({ documents: { [LOG]: () => new Response("x") } });
    await assert.rejects(fetchLog(aborted.transport, LOG, 1024, { signal: AbortSignal.abort(new Error("stop")) }));
    assert.equal(aborted.world.calls.fetches.length, 0, "an aborted signal stops a log fetch before it starts");
  });
});

describe("the logs and caching", () => {
  test("lifecycle evidence only from the production and partners logs", async () => {
    const disallowedLogs = [["log", "dev", "dnsid.ai"].join("."), ["log", "stg", "dnsid.ai"].join("."), "log-attacker.example"];
    for (const host of [...disallowedLogs, "log.dnsid.ai", "log.partners.dnsid.ai"]) {
      const url = `https://${host}/checkpoint`;
      const { world, transport } = setup({ documents: { [url]: () => new Response("checkpoint") } });
      if (host === "log.dnsid.ai" || host === "log.partners.dnsid.ai") {
        assert.equal(new TextDecoder().decode(await fetchLog(transport, url)), "checkpoint", host);
      } else {
        await rejectsWith(fetchLog(transport, url), "log_not_allowed");
        assert.equal(world.calls.fetches.length, 0, host);
      }
    }
  });
  test("declares all five C2SP guarantees (each is tested above)", () => {
    assert.deepEqual(setup().transport.resourceFetcher.securityGuarantees(), {
      httpsOnly: true, rejectsRedirects: true, validatesAllResolvedAddresses: true, connectsToValidatedAddress: true, boundsResponseDuringRead: true
    });
  });
  test("status and log evidence are never cached; ek and ku follow their publisher's Cache-Control; no credentials sent", async () => {
    const [ek, ku, su] = ["https://gov.example/.well-known/dnsid-ek.json", "https://agent.example/.well-known/jwks.json", "https://registry.example/v1/status/agent.example"];
    const { world, transport } = setup({
      txt: { "_dnsid.agent.example": `v=dnsid-draft-01;ek=${ek};gi=gov.example;ku=${ku};su=${su}` },
      documents: { [ek]: { keys: [] }, [ku]: { keys: [] }, [su]: { state: "ACTIVE" }, [LOG]: () => new Response("x") }
    });
    await transport.dnsResolver.fetchTXT("_dnsid.agent.example");
    for (const url of [ek, ku, su]) await transport.jsonFetcher(url);
    await fetchLog(transport);
    const mode = url => world.calls.fetches.find(f => f.url === url).cacheOverride;
    assert.deepEqual([ek, ku, su, LOG].map(mode), ["none", "none", "pass", "pass"]);
    assert.ok(world.calls.fetches.filter(f => f.backend === "doh").every(f => f.cacheOverride === "none"));
    for (const f of world.calls.fetches) assert.deepEqual([...f.headers.keys()], ["accept"], `no credentials or cookies: ${f.url}`);
  });
  test("evidence fetched once is reused within the request, without another backend request", async () => {
    const { world, transport } = setup({ documents: { [LOG]: () => new Response("bundle") } });
    await fetchLog(transport);
    await fetchLog(transport, LOG, 1024, { revalidate: true });
    assert.equal(world.calls.fetches.filter(f => f.url === LOG).length, 1);
  });
  test("each caller gets its own copy of memoised evidence: a plain Uint8Array, same bytes, unaffected by another's changes", async () => {
    const { world, transport } = setup({ documents: { [LOG]: () => new Response("bundle bytes") } });
    const [first, second] = [await fetchLog(transport), await fetchLog(transport)];
    assert.equal(world.calls.fetches.filter(f => f.url === LOG).length, 1, "still fetched once");
    for (const bytes of [first, second]) assert.equal(Object.getPrototypeOf(bytes), Uint8Array.prototype);
    assert.notEqual(first.buffer, second.buffer);
    assert.deepEqual(second, first);
    first.fill(0);
    assert.equal(new TextDecoder().decode(await fetchLog(transport)), "bundle bytes", "a change one caller made never reaches the next");
  });

  test("each caller gets its own copy of a memoised DNS answer: the same records, in new objects", async () => {
    const { transport } = setup({ txt: { "_dnsid.agent.example": "v=dnsid-draft-01;ek=https://gov.example/ek.json" } });
    const [records] = await transport.dnsResolver.fetchTXT("_dnsid.agent.example");
    records[0].strings[0] = "changed";
    records.length = 0;
    const [again] = await transport.dnsResolver.fetchTXT("_dnsid.agent.example");
    assert.equal(again.length, 1);
    assert.equal(again[0].strings.join(""), "v=dnsid-draft-01;ek=https://gov.example/ek.json");
  });

  test("copyBytes refuses anything but a plain Uint8Array rather than change its type; copyDohAnswer keeps the shape", () => {
    for (const value of [Buffer.from("x"), new Uint16Array(1), "x", null, new ArrayBuffer(1)]) assert.throws(() => copyBytes(value), TypeError);
    const answer = { status: 0, ad: true, answers: [{ name: "a.example.", type: 16, TTL: 60, data: "\"x\"" }], comments: ["c"] };
    const copy = copyDohAnswer(answer);
    assert.deepEqual(copy, answer);
    assert.notEqual(copy.answers[0], answer.answers[0]);
    assert.notEqual(copy.comments, answer.comments);
  });

  test("the first transport denial is kept for classification, and reset between passes", async () => {
    const { transport } = setup({ addresses: { "docs.example": ["10.0.0.1"] } });
    await assert.rejects(transport.jsonFetcher(DOC));
    assert.equal(transport.failure().reason, "unsafe_destination");
    transport.resetFailure();
    assert.equal(transport.failure(), null);
  });
});
