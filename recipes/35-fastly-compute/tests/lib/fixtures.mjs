// Test fixtures: DNSid identities with real keys and real signed records (TXT, ek and ku JWKS, status), a stub log for
// them (stub-log.mjs), a fake Fastly platform (fetch, Backend, CacheOverride) serving a fixture world, and a request signer. The
// replayed, recorded evidence of a publicly hosted identity is in hosted.mjs.
import { readFileSync } from "node:fs";

import { DNSID_DRAFT01_VERSION, DnsIdTxtRecord, toBase64Url } from "@dnsid-ai/sdk";
import { LocalKeyProvider } from "@dnsid-ai/sdk/node";
import { generateNonce, signHttpMessage } from "@dnsid-ai/http-signatures";

export { fixtureStack, stubLogRegistry } from "./stub-log.mjs";

export const PUBLIC_IPS = ["93.184.215.14", "151.101.1.57", "151.101.65.57", "23.20.11.126", "50.19.16.81", "18.164.174.45"];

const governanceKeys = new Map();

/** One entity (record-signing) key per governance, as a real accountable entity has. */
export async function governanceKey(governance) {
  if (!governanceKeys.has(governance)) {
    const entity = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const jwk = await crypto.subtle.exportKey("jwk", entity.publicKey);
    governanceKeys.set(governance, { entity, entityKey: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, kid: "entity-1", alg: "ES256", use: "sig" } });
  }
  return governanceKeys.get(governance);
}

/** A published DNSid identity: real Ed25519 operational key, real P-256 entity key, signed `_dnsid` record. */
export async function fixtureIdentity(domain, { governance = "trusted.example", status = "ACTIVE", loggedState = "ACTIVE", keyFile, registry = "registry.example" } = {}) {
  const operational = keyFile ? await LocalKeyProvider.fromFile(keyFile) : await LocalKeyProvider.generate("EdDSA");
  const signingKey = await operational.signingKey();
  const publicKey = { kty: signingKey.kty, crv: signingKey.crv, x: signingKey.x, kid: signingKey.kid, alg: "EdDSA", use: "sig" };

  const { entity, entityKey } = await governanceKey(governance);

  const record = new DnsIdTxtRecord();
  record.v = DNSID_DRAFT01_VERSION;
  record.gi = governance;
  record.ek = `https://${governance}/.well-known/dnsid-ek.json`;
  record.ku = `https://${domain}/.well-known/jwks.json`;
  record.lr = "microledger:ref";
  record.su = `https://${registry}/v1/status/${domain}`;
  record.agentFQDN = domain;
  const sg = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, entity.privateKey, new TextEncoder().encode(record.canonical()));
  record.sg = toBase64Url(new Uint8Array(sg));

  return {
    domain,
    governance,
    operational,
    signingKey,
    txt: record.serialize(),
    documents: {
      [record.ku]: { keys: [publicKey] },
      [record.ek]: { keys: [entityKey] },
      [record.su]: { state: status, lastTransitionAt: "2026-11-01T00:00:00Z", ...(status === "REVOKED" ? { revocationReason: "keyCompromise" } : {}) }
    },
    log: { loggedState, freshnessTime: null }
  };
}

const json = (status, body, headers = {}) => new Response(typeof body === "string" ? body : JSON.stringify(body), {
  status, headers: { "content-type": "application/json", ...headers }
});

/** A DoH JSON answer. */
export function dohAnswer(name, type, data, { status = 0, ad = false, ttl = 300, extra = [] } = {}) {
  const code = { A: 1, CNAME: 5, TXT: 16, AAAA: 28 }[type];
  return { Status: status, AD: ad, Answer: [...extra, ...data.map(d => ({ name, type: code, TTL: ttl, data: d }))] };
}

/**
 * A fake Fastly platform over a fixture world. Every evidence host resolves to a public address unless `world.addresses`
 * says otherwise; `world.documents` maps URLs to JSON bodies or functions; `world.origin` handles origin requests.
 * Records every fetch, every Backend registered and every CacheOverride.
 */
export function fakePlatform(world = {}) {
  const calls = { fetches: [], backends: [], origin: [] };
  const documents = { ...(world.documents ?? {}) };
  const txt = { ...(world.txt ?? {}) };
  const addresses = world.addresses ?? {};
  let ipIndex = 0;
  const assigned = {};
  const addressFor = host => assigned[host] ??= PUBLIC_IPS[ipIndex++ % PUBLIC_IPS.length];

  class Backend {
    constructor(config) {
      if (world.backendError) throw world.backendError;
      if (world.onBackend) world.onBackend(config);
      this.config = config;
      this.name = config.name;
      calls.backends.push(config);
    }
  }
  class CacheOverride {
    constructor(mode) { this.mode = typeof mode === "string" ? mode : "override"; }
  }

  function doh(url) {
    const name = url.searchParams.get("name").replace(/\.$/, "");
    const type = url.searchParams.get("type");
    if (world.doh) {
      const custom = world.doh(name, type);
      if (custom !== undefined) return custom instanceof Response ? custom : json(200, custom);
    }
    if (type === "TXT") {
      const value = txt[name];
      if (value === undefined) return json(200, { Status: 3, AD: false });
      return json(200, dohAnswer(name, "TXT", [`"${value}"`]));
    }
    if (type === "A") {
      const list = typeof addresses[name] === "function" ? addresses[name]() : addresses[name] ?? [addressFor(name)];
      return json(200, list.length ? dohAnswer(name, "A", list) : { Status: 0, AD: false, Answer: [] });
    }
    return json(200, { Status: 0, AD: false, Answer: [] });
  }

  async function platformFetch(url, init = {}) {
    const target = new URL(url);
    calls.fetches.push({ url, backend: init.backend, cacheOverride: init.cacheOverride?.mode, headers: new Headers(init.headers), method: init.method });
    const injected = world.fetchError?.(url, init);
    if (injected) throw injected;
    if (world.delay) await world.delay(url, init);
    if (init.backend === "doh") return doh(target);
    if (init.backend === "origin") {
      calls.origin.push({ url, init, headers: new Headers(init.headers) });
      return world.origin ? world.origin(url, init) : json(200, { ok: true });
    }
    if (!(init.backend instanceof Backend)) throw new Error(`fetch without an explicit backend: ${url}`);
    const doc = documents[url];
    if (doc === undefined) return json(404, { error: "not found" });
    if (typeof doc === "function") return doc(url, init);
    return json(200, doc, { "cache-control": "public, max-age=300" });
  }

  return {
    platform: { fetch: platformFetch, Backend, CacheOverride },
    calls,
    documents,
    txt,
    publish(identity) {
      txt[`_dnsid.${identity.domain}`] = identity.txt;
      Object.assign(documents, identity.documents);
    }
  };
}

/** Signs a request as `identity` (or with its key while claiming `claim`), as an agent would. */
export async function signedRequest(identity, url, { method = "GET", headers = {}, claim, created = Math.floor(Date.now() / 1000), components = ["@method", "@authority", "@target-uri"], label = "sig1" } = {}) {
  const request = new Request(url, { method, headers });
  return signHttpMessage(request, {
    label, components: [...components], keyId: `${claim ?? identity.domain}#${identity.signingKey.kid}`,
    alg: "ed25519", created, nonce: generateNonce()
  }, identity.operational, identity.signingKey);
}

/** The policy a test deployment uses. */
export function policyStore({ host = "edge.example", originHost = "bank.example", trusted = "trusted.example", restricted = "restricted.dnsid-edge.invalid" } = {}) {
  const entries = { host, origin_host: originHost, routes: "accounts,internal", "trusted.accounts": trusted, "trusted.internal": restricted };
  return () => key => entries[key] ?? null;
}

export function readJson(file) {
  return JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
}
