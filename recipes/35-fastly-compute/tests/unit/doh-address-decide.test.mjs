// DNS-over-HTTPS parsing, the address and name rules, the signature pre-checks, error classification, the explicit
// governance check, lifecycle evaluation and the route policy.
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { DNSSECState } from "@dnsid-ai/protocol";

import { createDohClient, parseCharacterStrings, parseDohAnswer } from "../../src/verifier/doh.js";
import { backendTarget, isPublicDnsName, isUnsafeAddress, parseIpv6 } from "../../src/verifier/address.js";
import { classify, evaluateLifecycle, inspectSignature, isTrustedEntity } from "../../src/verifier/decide.js";
import { loadPolicy, routeFor } from "../../src/verifier/config.js";
import { deny } from "../../src/verifier/errors.js";
import { dohAnswer } from "../lib/fixtures.mjs";

const client = answers => createDohClient({ query: async (name, type) => parseDohAnswer(answers(name, type)) });

describe("DNS over HTTPS", () => {
  test("TXT: strings, escapes and multiple character strings", async () => {
    assert.deepEqual(parseCharacterStrings('"v=dnsid-draft-01;gi=a" "b\\"c" "\\065\\066"'), ["v=dnsid-draft-01;gi=a", 'b"c', "AB"]);
    assert.throws(() => parseCharacterStrings("unquoted"));
    assert.throws(() => parseCharacterStrings('"unterminated'));
  });
  test("TXT: AD is VALID, no AD UNSIGNED, NXDOMAIN no records, SERVFAIL with a DNSSEC extended error FAILED", async () => {
    const v1 = [{ strings: ["v=1"], ttl: 300 }];
    for (const [answer, expected] of [
      [n => dohAnswer(n, "TXT", ['"v=1"'], { ad: true }), [v1, DNSSECState.VALID]],
      [n => dohAnswer(n, "TXT", ['"v=1"']), [v1, DNSSECState.UNSIGNED]],
      [() => ({ Status: 3, AD: false }), [[], DNSSECState.UNSIGNED]],
      [() => ({ Status: 2, AD: false, Comment: "EDE(6): DNSSEC Bogus" }), [[], DNSSECState.FAILED]]
    ]) assert.deepEqual(await client(answer).dnsResolver.fetchTXT("_dnsid.a.example"), expected);
    await assert.rejects(client(() => ({ Status: 2, AD: false })).dnsResolver.fetchTXT("_dnsid.a.example"), e => e.reason === "evidence_unavailable", "a plain SERVFAIL throws");
  });
  test("only the queried name's records (after its CNAME chain) count; a CNAME loop is refused", async () => {
    const chain = client(n => ({ Status: 0, AD: false, Answer: [{ name: n, type: 5, TTL: 60, data: "alias.example." },
      { name: "alias.example", type: 16, TTL: 60, data: '"v=alias"' }, { name: "unrelated.example", type: 16, TTL: 60, data: '"v=other"' }] }));
    assert.deepEqual((await chain.dnsResolver.fetchTXT("_dnsid.a.example"))[0], [{ strings: ["v=alias"], ttl: 60 }]);
    const loop = client(n => ({ Status: 0, AD: false, Answer: [{ name: n, type: 5, TTL: 1, data: "b.example." }, { name: "b.example", type: 5, TTL: 1, data: `${n}.` }] }));
    await assert.rejects(loop.resolveAddresses("a.example"), e => e.reason === "evidence_unavailable");
  });
  test("malformed answers are refused", () => {
    for (const body of [null, {}, { Status: "0", AD: false }, { Status: 0, AD: false, Answer: [{ name: "a", type: 1 }] }]) assert.throws(() => parseDohAnswer(body), e => e.reason === "evidence_unavailable");
  });
  test("addresses: A first, AAAA only when there is no A", async () => {
    const queried = [];
    const c = client((n, t) => { queried.push(t); return t === "A" ? dohAnswer(n, "A", ["93.184.215.14"]) : dohAnswer(n, "AAAA", ["2606:4700::1"]); });
    assert.deepEqual(await c.resolveAddresses("a.example"), ["93.184.215.14"]);
    assert.deepEqual(queried, ["A"]);
  });
});

describe("addresses and names", () => {
  test("public addresses are safe; anything that isn't a well-formed address is unsafe", () => {
    for (const a of ["93.184.215.14", "1.1.1.1", "8.8.8.8", "2606:4700::1111", "2a00:1450:4001:81b::200e", "64:ff9b::808:808"]) assert.equal(isUnsafeAddress(a), false, a);
    for (const a of ["", "1.2.3", "1.2.3.4.5", "01.2.3.4", "256.1.1.1", "::g", "1::2::3", "fe80::1%eth0", "localhost", "[::1]"]) assert.equal(isUnsafeAddress(a), true, a);
  });
  test("DNS names", () => {
    for (const n of ["a.example", "dnsid.dnsid-sandbox.io", "x-1.y.z"]) assert.equal(isPublicDnsName(n), true, n);
    for (const n of ["localhost", "a.localhost", "single", "1.2.3.4", "a..example", "-a.example", "a-.example", "A.example", "a.example.", "a_b.example", "a.123"]) assert.equal(isPublicDnsName(n), false, n);
  });
  test("IPv6 parsing handles compression and embedded IPv4; backend targets bracket IPv6", () => {
    assert.deepEqual(parseIpv6("::ffff:10.0.0.1").slice(10), [255, 255, 10, 0, 0, 1]);
    assert.equal(parseIpv6("1:2:3:4:5:6:7:8:9"), null);
    assert.equal(parseIpv6("1:2:3:4:5:6:7::8"), null);
    assert.equal(backendTarget("1.2.3.4", 443), "1.2.3.4:443");
    assert.equal(backendTarget("2606:4700::1", 443), "[2606:4700::1]:443");
  });
});

describe("signature pre-checks", () => {
  const now = Date.UTC(2026, 10, 13, 12, 0, 0);
  const nowS = now / 1000;
  const raw = (input, signature = "sig1=:AAAA:") => new Headers({ "signature-input": input, signature });
  const headers = (created, extra = "") => raw(`sig1=("@method" "@authority" "@target-uri");created=${created};keyid="agent.example#k1";alg="ed25519"${extra}`);
  test("a well-formed signature passes and names the claimed domain, up to the edges of the window", () => {
    assert.deepEqual(inspectSignature(headers(nowS), now), { label: "sig1", claimedDomain: "agent.example" });
    for (const created of [nowS - 329, nowS + 29]) assert.doesNotThrow(() => inspectSignature(headers(created), now));
  });
  test("created outside the window, expired, no created, no keyid domain, mismatched labels", () => {
    for (const [h, reason] of [
      [headers(nowS - 331), "signature_expired"], [headers(nowS + 31), "signature_expired"], [headers(nowS, `;expires=${nowS - 60}`), "signature_expired"],
      [raw('sig1=("@method");keyid="a.example#k"'), "malformed_signature"], [raw(`sig1=("@method");created=${nowS};keyid="k"`), "malformed_signature"],
      [raw(`sig1=("@method");created=${nowS};keyid="a.example#k"`, "sig2=:AAAA:"), "malformed_signature"]
    ]) assert.throws(() => inspectSignature(h, now), e => e.reason === reason);
  });
});

describe("classification", () => {
  test("SDK codes map to stable reasons, and a transport denial behind an SDK error wins", () => {
    const sdk = (code, extra = {}) => Object.assign(new Error(code), { code, ...extra });
    for (const [error, reason] of [
      [sdk("CounterpartyNotAccepted"), "untrusted_governance"], [sdk("StatusNotActive", { agentState: "REVOKED" }), "revoked"],
      [sdk("StatusNotActive", { agentState: "RETIRED" }), "not_active"], [sdk("KeyNotFound"), "key_not_found"],
      [sdk("RecordNotFound"), "identity_not_found"], [sdk("DNSSECFailed"), "dnssec_failed"],
      [sdk("LogError"), "lifecycle_unverified"], [sdk("SignatureInvalid"), "signature_invalid"],
      [Object.assign(new Error("x"), { name: "AbortError" }), "verification_timeout"], [new Error("unknown"), "signature_invalid"]
    ]) assert.equal(classify(error).reason, reason, error.code ?? error.name);
    assert.equal(classify(sdk("TLSError"), deny("unsafe_destination", "10.0.0.1")).reason, "unsafe_destination");
  });
});

describe("governance and lifecycle", () => {
  test("exact governance ID and optional key pins", () => {
    const list = [{ governanceId: "a.invalid" }, { governanceId: "b.invalid", entityKeyThumbprints: ["T1"] }];
    // The last case: a subdomain of a trusted governance isn't trusted.
    for (const [id, thumbprint, trusted] of [["a.invalid", "anything", true], ["b.invalid", "T1", true], ["b.invalid", "T2", false], ["c.invalid", "T1", false], ["sub.a.invalid", "x", false]]) {
      assert.equal(isTrustedEntity(list, id, thumbprint), trusted, `${id} ${thumbprint}`);
    }
  });
  test("lifecycle: ACTIVE and fresh only", () => {
    const now = Date.now();
    const at = (loggedState, offset) => ({ loggedState, freshnessTime: typeof offset === "number" ? new Date(now + offset) : offset });
    assert.equal(evaluateLifecycle(at("ACTIVE", -1000), now), 1000);
    assert.equal(evaluateLifecycle(at("ACTIVE", 4000), now), 0);
    for (const [lifecycle, reason] of [
      [at("REVOKED", 0), "revoked"], [at("RETIRED", 0), "not_active"], [at("ACTIVE", -300_001), "evidence_stale"],
      [at("ACTIVE", 5_001), "evidence_stale"], [at("ACTIVE", "yesterday"), "evidence_stale"], [undefined, "lifecycle_unverified"]
    ]) assert.throws(() => evaluateLifecycle(lifecycle, now), e => e.reason === reason, reason);
  });
});

describe("route policy from the Config Store", () => {
  const store = entries => key => entries[key] ?? null;
  const base = { host: "edge.example", origin_host: "bank.example", routes: "accounts,internal", "trusted.accounts": "dnsid-sandbox.io, other.example", "trusted.internal": "restricted.dnsid-edge.invalid" };
  test("routes, governance lists and pins parse", () => {
    const pin = `${"a".repeat(42)}c`;   // canonical: the last character's two padding bits are zero
    const policy = loadPolicy(store({ ...base, "trusted.internal": `restricted.dnsid-edge.invalid#${pin}` }));
    assert.deepEqual(policy.routes[0], { name: "accounts", prefix: "/accounts", trustedEntities: [{ governanceId: "dnsid-sandbox.io" }, { governanceId: "other.example" }] });
    assert.deepEqual(policy.routes[1].trustedEntities, [{ governanceId: "restricted.dnsid-edge.invalid", entityKeyThumbprints: [pin] }]);
  });
  test("routes match on a path-segment boundary", () => {
    const policy = loadPolicy(store(base));
    const routes = { "/accounts": "accounts", "/accounts/acct-1": "accounts", "/accountsx": null, "/internal/x": "internal", "/": null };
    for (const [path, name] of Object.entries(routes)) assert.equal(name === null ? routeFor(policy, path) : routeFor(policy, path).name, name, path);
  });
  test("missing or invalid entries are denials, never an open route", () => {
    for (const broken of [{ host: "" }, { routes: "" }, { "trusted.accounts": "" }, { "trusted.accounts": "not a domain!" }, { routes: "../etc" }, { "trusted.internal": "x.example#short" }]) {
      assert.throws(() => loadPolicy(store({ ...base, ...broken })), e => e.reason === "config_unavailable", JSON.stringify(broken));
    }
  });
  test("an entry with a second # section, or a governance ID listed twice, is refused, not read in part", () => {
    const pin = `${"a".repeat(42)}c`;
    for (const [trusted, why] of [
      [`dnsid-sandbox.io#${pin}#junk`, /more than one #/],
      [`dnsid-sandbox.io#${pin}#`, /more than one #/],
      ["dnsid-sandbox.io, other.example, DNSid-Sandbox.io.", /lists dnsid-sandbox\.io twice/],
      [`dnsid-sandbox.io#${pin}, dnsid-sandbox.io`, /lists dnsid-sandbox\.io twice/]
    ]) assert.throws(() => loadPolicy(store({ ...base, "trusted.accounts": trusted })), e => e.reason === "config_unavailable" && why.test(e.message), trusted);
  });
});
