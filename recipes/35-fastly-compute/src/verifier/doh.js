// DNS over HTTPS (Cloudflare's JSON API): the identity's `_dnsid` TXT record for the SDK, and the A/AAAA records of
// every evidence host for the transport's address check. Compute has no DNS API. DNSSEC: the resolver's AD bit maps to
// VALID, no AD to UNSIGNED, and a SERVFAIL carrying a DNSSEC extended error (RFC 8914 codes 1-12) to FAILED, which the
// SDK's `auto` mode rejects (decision D-04). The TXT parser follows Cloudflare recipe 32.
import { DNSSECState } from "@dnsid-ai/protocol";

import { deny } from "./errors.js";
import { parseIpv4, parseIpv6 } from "./address.js";

const TYPE = Object.freeze({ A: 1, CNAME: 5, TXT: 16, AAAA: 28 });
const DNSSEC_EDE = /EDE\((?:[1-9]|1[0-2])\)/;
const MAX_CNAME_CHAIN = 8;

/** Validates the shape of a DoH JSON answer; throws `evidence_unavailable` if it isn't one. */
export function parseDohAnswer(body) {
  const ok = body && typeof body === "object" && Number.isInteger(body.Status) && body.Status >= 0 &&
    typeof body.AD === "boolean" &&
    (body.Answer === undefined || (Array.isArray(body.Answer) && body.Answer.every(a =>
      a && typeof a.name === "string" && Number.isInteger(a.type) && Number.isInteger(a.TTL) && a.TTL >= 0 &&
      typeof a.data === "string")));
  if (!ok) throw deny("evidence_unavailable", "malformed DNS-over-HTTPS answer");
  const comments = typeof body.Comment === "string" ? [body.Comment] : Array.isArray(body.Comment) ? body.Comment : [];
  return { status: body.Status, ad: body.AD, answers: body.Answer ?? [], comments };
}

/**
 * Parses quoted DNS TXT data into separate strings, decoding escaped characters and three-digit decimal byte escapes.
 * Throws for unquoted or unterminated data.
 */
export function parseCharacterStrings(data) {
  const out = [];
  let i = 0;
  while (i < data.length) {
    if (data[i] === " ") {
      i++;
      continue;
    }
    if (data[i] !== "\"") throw new Error("malformed TXT data");
    i++;
    const bytes = [];
    while (data[i] !== "\"") {
      if (i >= data.length) throw new Error("unterminated TXT string");
      if (data[i] === "\\") {
        const ddd = /^\d{3}/.exec(data.slice(i + 1, i + 4));
        if (ddd) {
          bytes.push(Number(ddd[0]));
          i += 4;
          continue;
        }
        i++;
        if (i >= data.length) throw new Error("unterminated TXT string");
      }
      const ch = String.fromCodePoint(data.codePointAt(i));
      bytes.push(...new TextEncoder().encode(ch));
      i += ch.length;
    }
    i++;
    out.push(new TextDecoder().decode(new Uint8Array(bytes)));
  }
  return out;
}

const normalizeName = name => name.toLowerCase().replace(/\.$/, "");

/**
 * Follows the CNAME chain in an answer from `name` and returns its final owner name, or throws if the chain loops or is
 * too long. Records for other owners are ignored.
 */
function finalOwner(name, answers) {
  let owner = normalizeName(name);
  for (let hops = 0; hops <= MAX_CNAME_CHAIN; hops++) {
    const cname = answers.find(a => a.type === TYPE.CNAME && normalizeName(a.name) === owner);
    if (!cname) return owner;
    owner = normalizeName(cname.data);
  }
  throw deny("evidence_unavailable", `CNAME chain for ${name} is too long`);
}

/**
 * Creates the DoH client. `query(name, type)` returns the parsed JSON answer; the transport supplies it, so every DoH
 * request is counted and bounded like any other backend request.
 */
export function createDohClient({ query }) {
  async function fetchTXT(name) {
    const answer = await query(name, "TXT");
    if (answer.status === 2 && answer.comments.some(c => DNSSEC_EDE.test(c))) return [[], DNSSECState.FAILED];
    const state = answer.ad ? DNSSECState.VALID : DNSSECState.UNSIGNED;
    if (answer.status === 3) return [[], state];
    if (answer.status !== 0) throw deny("evidence_unavailable", `DNS rcode ${answer.status} for ${name}`);
    const owner = finalOwner(name, answer.answers);
    const records = answer.answers
      .filter(a => a.type === TYPE.TXT && normalizeName(a.name) === owner)
      .map(a => ({ strings: parseCharacterStrings(a.data), ttl: a.TTL }));
    return [records, state];
  }

  async function addressesOf(host, type) {
    const answer = await query(host, type);
    if (answer.status === 2 && answer.comments.some(c => DNSSEC_EDE.test(c))) {
      throw deny("dnssec_failed", `DNSSEC validation failed for ${host}`);
    }
    if (answer.status === 3) return [];
    if (answer.status !== 0) throw deny("evidence_unavailable", `DNS rcode ${answer.status} for ${host}`);
    finalOwner(host, answer.answers);
    const wanted = TYPE[type];
    // Every address in the answer counts, whatever its owner: a mixed or partly unrelated answer is checked whole.
    return answer.answers.filter(a => a.type === wanted).map(a => a.data);
  }

  /**
   * Resolves a host's A records, or its AAAA records when it has no A record. Returns every address in the answer,
   * each checked to be a well-formed literal; the caller decides whether they are acceptable.
   */
  async function resolveAddresses(host) {
    let addresses = await addressesOf(host, "A");
    let family = 4;
    if (addresses.length === 0) {
      addresses = await addressesOf(host, "AAAA");
      family = 6;
    }
    if (addresses.length === 0) throw deny("evidence_unavailable", `${host} has no A or AAAA record`);
    for (const address of addresses) {
      if ((family === 4 ? parseIpv4(address) : parseIpv6(address)) === null) {
        throw deny("unsafe_destination", `${host} resolved to a malformed address`);
      }
    }
    return addresses;
  }

  return { dnsResolver: { fetchTXT }, resolveAddresses };
}

export { TYPE as DNS_TYPE };
