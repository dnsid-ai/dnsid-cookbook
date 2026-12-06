// The evidence transport: every fetch the verifier makes for an identity's documents (`ek`, `ku`, `su`) and its log
// evidence goes through here, and so does every DNS-over-HTTPS query. For a document or log URL it
//   1. accepts only https: on port 443 to a DNS name (no IP literal, no userinfo, no single label, no localhost);
//   2. resolves the name over DoH (A, or AAAA when there is no A record) and refuses the fetch if ANY address in the
//      answer is non-public (address.js), so mixed answers and CNAMEs to private names are refused, not filtered;
//   3. registers a dynamic backend whose target is the validated address, with the name kept for SNI, the certificate
//      check and Host, so Fastly connects to exactly the address that was checked (no second resolution: rebinding
//      can't redirect it);
//   4. treats any 3xx as an error, sends no credentials, and counts bytes while reading, stopping at the cap.
// That is what makes the five C2SP fetch guarantees it declares to the SDK's log package true (decision D-18).
//
// It also keeps the request's counters (backend requests, dynamic backends, bytes) and enforces their caps, races every
// fetch against the request's deadline, and rechecks the deadline after every `new Backend()`, which can block.
import { VerificationError } from "@dnsid-ai/sdk";
import { sha256 } from "@noble/hashes/sha2.js";

import {
  ALLOWED_LOG_HOSTS, BACKEND_TIMEOUTS, DOH_BACKEND, DOH_URL, MAX_BACKEND_REQUESTS, JSON_CERT_LIFETIME_S,
  MAX_DYNAMIC_BACKENDS, MAX_JSON_BYTES, MAX_LOG_RESPONSE_BYTES, MAX_TOTAL_BYTES
} from "./limits.js";
import { backendTarget, isPublicDnsName, isUnsafeAddress, parseIpv4, parseIpv6 } from "./address.js";
import { createDohClient, parseDohAnswer } from "./doh.js";
import { deny, describe, isDenial } from "./errors.js";

const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");

/** The SDK transport's "private or loopback" test, used only for the local build's named private hosts (D-16). */
function isPrivateOrLoopback(address) {
  const v4 = parseIpv4(address);
  if (v4) {
    const [a, b] = v4;
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const v6 = parseIpv6(address);
  if (!v6) return false;
  const loopback = v6.slice(0, 15).every(x => x === 0) && v6[15] === 1;
  return loopback || (v6[0] & 0xfe) === 0xfc;
}

/**
 * A copy of fetched bytes, of the same type: a plain Uint8Array, which is all readBounded makes. Anything else is
 * refused rather than copied into another type.
 */
export function copyBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || Object.getPrototypeOf(bytes) !== Uint8Array.prototype) {
    throw new TypeError("evidence transport: fetched bytes must be a plain Uint8Array");
  }
  return new Uint8Array(bytes);
}

/** A copy of a parsed DoH answer (parseDohAnswer's shape): new arrays and record objects, the same values. */
export function copyDohAnswer(answer) {
  return {
    status: answer.status,
    ad: answer.ad,
    answers: answer.answers.map(record => ({ ...record })),
    comments: [...answer.comments]
  };
}

function matchesHostList(host, list) {
  return list.some(entry => entry.startsWith(".")
    ? host === entry.slice(1) || host.endsWith(entry)
    : host === entry);
}

/** A platform error from `fetch` that is Fastly's per-execution backend-request limit (a catchable service limit). */
function isBackendRequestLimit(error) {
  return /limit/i.test(String(error?.message ?? error)) && /request|backend/i.test(String(error?.message ?? error));
}

/**
 * @param {object} options
 * @param {{ fetch: Function, Backend: Function, CacheOverride: Function }} options.platform Fastly's fetch, Backend
 *   and CacheOverride (fakes in the unit tests)
 * @param {ReturnType<import("./budget.js").createBudget>} options.budget
 * @param {{ privateAddressHosts: string[], evidencePort: number, evidenceCaCertificate?: string }} options.profile
 * @param {object} [options.limits] lower caps, for tests only
 */
export function createEvidenceTransport({ platform, budget, profile, limits = {} }) {
  const caps = {
    backendRequests: limits.backendRequests ?? MAX_BACKEND_REQUESTS,
    dynamicBackends: limits.dynamicBackends ?? MAX_DYNAMIC_BACKENDS,
    jsonBytes: limits.jsonBytes ?? MAX_JSON_BYTES,
    logBytes: limits.logBytes ?? MAX_LOG_RESPONSE_BYTES,
    totalBytes: limits.totalBytes ?? MAX_TOTAL_BYTES
  };
  const counters = { backendRequests: 0, dynamicBackends: 0, bytes: 0, dohQueries: 0 };
  // url → Promise<Uint8Array>, and DoH key → Promise<answer>, for this request only. Every caller is handed its own
  // copy (copyBytes, copyDohAnswer), so nothing one verification pass does to what it was given reaches another.
  const memo = new Map();
  const addressMemo = new Map();      // host → Promise<string>
  const backendMemo = new Map();      // `${host}|${address}` → Backend
  const cacheableUrls = new Set();    // the ek and ku URLs named by the identity records this request read
  let failure = null;

  function remember(error) {
    if (!failure && isDenial(error)) failure = error;
    return error;
  }

  async function guarded(fn) {
    try {
      return await fn();
    } catch (error) {
      throw remember(error);
    }
  }

  function cacheOverride(mode) {
    // "pass": never cached (status and log evidence). "none": Fastly's HTTP cache follows the publisher's own
    // Cache-Control (observed max-age=300 for DoH answers, ek and ku). A cap in code would need Fastly's HTTP cache
    // hook API (`afterSend`), which Fastly enables per account through Support, so it isn't used.
    return new platform.CacheOverride(mode === "pass" ? "pass" : "none");
  }

  async function send(url, { backend, accept, cache }) {
    budget.check("before a backend request");
    if (counters.backendRequests >= caps.backendRequests) {
      throw deny("evidence_budget", `more than ${caps.backendRequests} backend requests`);
    }
    counters.backendRequests++;
    let response;
    try {
      response = await budget.race(platform.fetch(url, {
        method: "GET",
        headers: { accept },
        backend,
        cacheOverride: cacheOverride(cache)
      }));
    } catch (error) {
      if (isDenial(error)) throw error;
      if (isBackendRequestLimit(error)) throw deny("backend_request_limit", describe(error));
      throw deny("evidence_unavailable", `${new URL(url).host}: ${describe(error)}`);
    }
    return response;
  }

  async function readBounded(response, maxBytes, host) {
    const declared = Number(response.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw deny("response_too_large", `${host} declared ${declared} bytes (cap ${maxBytes})`);
    }
    if (!response.body) return new Uint8Array(0);
    const reader = response.body.getReader();
    const chunks = [];
    let length = 0;
    for (;;) {
      const { done, value } = await budget.race(reader.read());
      if (done) break;
      length += value.byteLength;
      counters.bytes += value.byteLength;
      if (length > maxBytes || counters.bytes > caps.totalBytes) {
        await reader.cancel().catch(() => {});
        throw deny("response_too_large", length > maxBytes
          ? `${host} sent more than ${maxBytes} bytes`
          : `evidence exceeded ${caps.totalBytes} bytes in total`);
      }
      chunks.push(value);
    }
    const out = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  }

  // DNS over HTTPS through the static `doh` backend.
  async function dohQuery(name, type) {
    const key = `${type} ${name}`;
    if (!memo.has(key)) {
      memo.set(key, (async () => {
        const fqdn = name.endsWith(".") ? name : `${name}.`;
        const url = `${DOH_URL}?name=${encodeURIComponent(fqdn)}&type=${type}&do=1`;
        counters.dohQueries++;
        const response = await send(url, { backend: DOH_BACKEND, accept: "application/dns-json", cache: "publisher" });
        if (response.status !== 200) {
          await response.body?.cancel().catch(() => {});
          throw deny("evidence_unavailable", `DNS-over-HTTPS answered ${response.status}`);
        }
        const bytes = await readBounded(response, caps.jsonBytes, "DNS-over-HTTPS");
        let body;
        try {
          body = JSON.parse(new TextDecoder().decode(bytes));
        } catch {
          throw deny("evidence_unavailable", "DNS-over-HTTPS answer isn't JSON");
        }
        return parseDohAnswer(body);
      })());
    }
    return memo.get(key).then(copyDohAnswer);
  }

  const doh = createDohClient({ query: dohQuery });

  function validateUrl(url) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw deny("destination_not_allowed", "not a URL");
    }
    if (parsed.protocol !== "https:") throw deny("destination_not_allowed", `${parsed.protocol} isn't HTTPS`);
    if (parsed.port !== "" && parsed.port !== "443") throw deny("destination_not_allowed", `port ${parsed.port}`);
    if (parsed.username || parsed.password) throw deny("destination_not_allowed", "credentials in the URL");
    if (!isPublicDnsName(parsed.hostname)) throw deny("destination_not_allowed", `${parsed.hostname} isn't a DNS name`);
    return parsed;
  }

  /** The address a fetch to `host` will connect to: every resolved address checked, the first one used. */
  function validatedAddress(host) {
    if (!addressMemo.has(host)) {
      addressMemo.set(host, (async () => {
        const addresses = await doh.resolveAddresses(host);
        if (matchesHostList(host, profile.privateAddressHosts)) {
          // Local build only: a listed name must resolve to private or loopback addresses and nothing else.
          if (!addresses.every(isPrivateOrLoopback)) throw deny("unsafe_destination", `${host} isn't all private`);
        } else if (addresses.some(isUnsafeAddress)) {
          throw deny("unsafe_destination", `${host} resolves to a non-public address`);
        }
        return addresses[0];
      })());
    }
    return addressMemo.get(host);
  }

  async function backendFor(host) {
    const address = await validatedAddress(host);
    const key = `${host}|${address}`;
    if (backendMemo.has(key)) return backendMemo.get(key);
    if (counters.dynamicBackends >= caps.dynamicBackends) {
      throw deny("evidence_budget", `more than ${caps.dynamicBackends} dynamic backends`);
    }
    budget.check("before registering a dynamic backend");
    const name = `ev-${toHex(sha256(new TextEncoder().encode(key))).slice(0, 16)}`;
    let backend;
    try {
      backend = new platform.Backend({
        name,
        target: backendTarget(address, profile.evidencePort),
        hostOverride: host,
        useSSL: true,
        sniHostname: host,
        certificateHostname: host,
        ...(profile.evidenceCaCertificate ? { caCertificate: profile.evidenceCaCertificate } : {}),
        tlsMinVersion: 1.2,
        ...BACKEND_TIMEOUTS
      });
    } catch (error) {
      throw deny("backend_unavailable", describe(error));
    }
    counters.dynamicBackends++;
    // Registration blocks while the service is at its dynamic-backend limit, and no timer can interrupt it.
    budget.check("after registering a dynamic backend");
    backendMemo.set(key, backend);
    return backend;
  }

  /** Fetches one evidence resource through a validated-address dynamic backend. */
  function fetchEvidence(url, { maxBytes, cache, accept }) {
    if (!memo.has(url)) {
      memo.set(url, (async () => {
        const parsed = validateUrl(url);
        const backend = await backendFor(parsed.hostname);
        const response = await send(parsed.href, { backend, accept, cache });
        if (response.status >= 300 && response.status < 400) {
          await response.body?.cancel().catch(() => {});
          throw deny("redirect_refused", `${parsed.hostname} answered ${response.status}`);
        }
        if (response.status !== 200) {
          await response.body?.cancel().catch(() => {});
          throw Object.assign(deny("evidence_unavailable", `${parsed.hostname} answered ${response.status}`), { httpStatus: response.status });
        }
        return readBounded(response, maxBytes, parsed.hostname);
      })());
    }
    return memo.get(url).then(copyBytes);
  }

  /** The SDK's DNS resolver: TXT over DoH. Notes the ek and ku URLs it reads, which may be cached. */
  const dnsResolver = {
    fetchTXT: (name, options) => guarded(async () => {
      options?.signal?.throwIfAborted();
      const result = await doh.dnsResolver.fetchTXT(name);
      for (const record of result[0]) {
        for (const field of record.strings.join("").split(";")) {
          const [tag, ...rest] = field.split("=");
          if (tag.trim() === "ek" || tag.trim() === "ku") cacheableUrls.add(rest.join("=").trim());
        }
      }
      return result;
    })
  };

  function hostAllowed(host, allowed, boundary) {
    return host === allowed || (boundary === true && host.endsWith(`.${allowed}`));
  }

  /** The SDK's JSON fetcher (ek, ku, su). `tlsCert.notAfter` is a cache bound, not the peer certificate (F-12). */
  const jsonFetcher = (url, opts = {}) => guarded(async () => {
    opts.signal?.throwIfAborted();
    const parsed = validateUrl(url);
    if (opts.allowedHost && !hostAllowed(parsed.hostname, opts.allowedHost, opts.domainBoundary)) {
      throw deny("destination_not_allowed", `${parsed.hostname} isn't ${opts.allowedHost}`);
    }
    const maxBytes = Math.min(opts.maxResponseBytes ?? caps.jsonBytes, caps.jsonBytes);
    const bytes = await fetchEvidence(parsed.href, {
      maxBytes,
      cache: cacheableUrls.has(url) && !opts.revalidate ? "publisher" : "pass",
      accept: "application/json"
    }).catch(error => {
      // An HTTP answer (a revoked agent's keys answer 410) is the SDK's HTTPError, so the SDK still reads the status
      // it fetches beside the keys and reports a REVOKED identity as StatusNotActive.
      if (!error.httpStatus) throw error;
      throw new VerificationError(error.message, { code: "HTTPError", cause: error });
    });
    let data;
    try {
      data = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      throw deny("evidence_unavailable", `${parsed.hostname} didn't answer JSON`);
    }
    return { data, tlsCert: { notAfter: new Date(Date.now() + JSON_CERT_LIFETIME_S * 1000), san: [parsed.hostname] } };
  });

  /** The C2SP resource fetcher for the SDK's log package: only the allowed logs, never cached. */
  const resourceFetcher = {
    fetchBounded: (url, maxBytes, options = {}) => guarded(async () => {
      options.signal?.throwIfAborted();
      const parsed = validateUrl(url);
      if (!ALLOWED_LOG_HOSTS.includes(parsed.hostname)) {
        throw deny("log_not_allowed", `${parsed.hostname} isn't an accepted DNSid log`);
      }
      const cap = Math.min(Number.isSafeInteger(maxBytes) && maxBytes > 0 ? maxBytes : caps.logBytes, caps.logBytes);
      const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : budget.remaining();
      return budget.race(fetchEvidence(parsed.href, { maxBytes: cap, cache: "pass", accept: "*/*" }), timeoutMs);
    }),
    securityGuarantees: () => ({
      httpsOnly: true,
      rejectsRedirects: true,
      validatesAllResolvedAddresses: true,
      connectsToValidatedAddress: true,
      boundsResponseDuringRead: true
    })
  };

  return {
    counters,
    dnsResolver,
    jsonFetcher,
    resourceFetcher,
    /** The first denial any fetch produced in the current pass, if any: the specific reason behind an SDK error. */
    failure: () => failure,
    resetFailure() {
      failure = null;
    }
  };
}
