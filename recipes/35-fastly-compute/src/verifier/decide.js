// The verification decision for one request, in the reference integration's order: the RFC 9421 signature (and the
// signer's identity, which the SDK resolves to find the key), the explicit governance check, non-revocation, and the
// freshness of the lifecycle evidence. Every failure is an EdgeDenial with a stable reason.
import { createIdentityVerifier } from "@dnsid-ai/sdk";
import { HttpSignaturesProfile, parseSignature, parseSignatureInput } from "@dnsid-ai/http-signatures";
import { createDnsidManagedVerificationRegistry } from "@dnsid-ai/log-c2sp-tlog";

import {
  EVIDENCE_FUTURE_SKEW_MS, EVIDENCE_MAX_AGE_MS, SIGNATURE_CLOCK_SKEW_S, SIGNATURE_MAX_AGE_S
} from "./limits.js";
import { deny, describe, isDenial } from "./errors.js";

/** The verify-only profile's name: it names this verifier, never a trusted signer. */
const PROFILE_DOMAIN = "dnsid-edge.invalid";

/**
 * Checks the signature headers before any evidence is fetched: exactly one signature, well formed, with a `keyid` and a
 * `created` inside the window. The SDK checks all of this again; checking it here first gives each failure its own
 * reason and costs no backend request.
 */
export function inspectSignature(headers, nowMs) {
  const input = headers.get("signature-input");
  const signature = headers.get("signature");
  if (input === null && signature === null) throw deny("unsigned", "no Signature or Signature-Input header");
  if (input === null || signature === null) throw deny("malformed_signature", "Signature and Signature-Input must both be present");
  let inputs;
  let signatures;
  try {
    inputs = parseSignatureInput(input);
    signatures = parseSignature(signature);
  } catch (error) {
    throw deny("malformed_signature", describe(error));
  }
  if (inputs.size !== 1 || signatures.size !== 1) {
    throw deny("signature_count", `exactly one signature is required (${inputs.size} found)`);
  }
  const [params] = inputs.values();
  if (!signatures.has(params.label)) throw deny("malformed_signature", "Signature and Signature-Input labels differ");
  if (typeof params.keyId !== "string" || !params.keyId.includes("#")) {
    throw deny("malformed_signature", "keyid must be <domain>#<kid>");
  }
  if (!Number.isSafeInteger(params.created)) throw deny("malformed_signature", "the signature has no created time");
  const nowS = Math.floor(nowMs / 1000);
  if (params.created < nowS - SIGNATURE_MAX_AGE_S - SIGNATURE_CLOCK_SKEW_S) {
    throw deny("signature_expired", `created ${nowS - params.created} s ago`);
  }
  if (params.created > nowS + SIGNATURE_CLOCK_SKEW_S) {
    throw deny("signature_expired", `created ${params.created - nowS} s in the future`);
  }
  if (Number.isSafeInteger(params.expires) && params.expires < nowS - SIGNATURE_CLOCK_SKEW_S) {
    throw deny("signature_expired", "the signature's expires time has passed");
  }
  return { label: params.label, claimedDomain: params.keyId.slice(0, params.keyId.indexOf("#")).toLowerCase() };
}

const SDK_REASONS = Object.freeze({
  CounterpartyNotAccepted: "untrusted_governance",
  RecordNotFound: "identity_not_found",
  KeyNotFound: "key_not_found",
  DNSSECFailed: "dnssec_failed",
  DNSResolution: "evidence_unavailable",
  TLSError: "evidence_unavailable",
  HTTPError: "evidence_unavailable",
  StatusUnavailable: "evidence_unavailable",
  LogError: "lifecycle_unverified",
  KeyAgeExceeded: "identity_unverified",
  RecordInvalid: "identity_unverified",
  SignatureInvalid: "signature_invalid"
});

function isAbort(error) {
  return error?.name === "AbortError" || error?.name === "TimeoutError";
}

/**
 * Maps whatever verification threw to a denial. A denial raised by the evidence transport (the first one in this pass)
 * is more specific than the SDK error that wraps it, so it wins.
 */
export function classify(error, transportFailure, fallback = "signature_invalid") {
  if (isDenial(error)) return error;
  if (isDenial(error?.cause)) return error.cause;
  if (isDenial(error?.reason)) return error.reason;
  const code = typeof error?.code === "string" ? error.code : undefined;
  // A status the SDK established outranks any fetch failure beside it.
  if (code === "StatusNotActive") {
    return deny(error.agentState === "REVOKED" ? "revoked" : "not_active", describe(error));
  }
  if (transportFailure) return transportFailure;
  if (isAbort(error)) return deny("verification_timeout", describe(error));
  return deny(SDK_REASONS[code] ?? fallback, `${code ?? "error"}: ${describe(error)}`);
}

/**
 * classify(), except that any failure once the deadline has passed is `verification_timeout`: past the deadline the SDK
 * reports running out of time in its own words (for example "verification timeout must be finite and positive"), which
 * must not read as a signature or lifecycle failure.
 */
export function classifyWithin(budget, error, transportFailure, fallback) {
  const direct = isDenial(error) ? error : isDenial(error?.cause) ? error.cause : null;
  if (direct) return direct;
  if (budget.expired()) return deny("verification_timeout", `the deadline passed: ${describe(error)}`);
  return classify(error, transportFailure, fallback);
}

/** The explicit trustedEntities check: an exact governance ID and, when pins are configured, a pinned entity key. */
export function isTrustedEntity(trustedEntities, governanceId, signingKeyThumbprint) {
  const entry = trustedEntities.find(item => item.governanceId === governanceId);
  if (!entry) return false;
  return !entry.entityKeyThumbprints || entry.entityKeyThumbprints.includes(signingKeyThumbprint);
}

/** Checks the evidence `verifyNonRevocation()` returned: ACTIVE, and fresh. Returns the evidence's age (ms). */
export function evaluateLifecycle(evidence, nowMs) {
  if (!evidence || typeof evidence !== "object") throw deny("lifecycle_unverified", "no lifecycle evidence returned");
  if (evidence.loggedState === "REVOKED") throw deny("revoked", "the log records the identity as REVOKED");
  if (evidence.loggedState !== "ACTIVE") throw deny("not_active", `logged state ${evidence.loggedState}`);
  const freshness = evidence.freshnessTime;
  if (!(freshness instanceof Date) || Number.isNaN(freshness.getTime())) {
    throw deny("evidence_stale", "lifecycle evidence has no valid freshness time");
  }
  const ageMs = nowMs - freshness.getTime();
  if (ageMs < -EVIDENCE_FUTURE_SKEW_MS) throw deny("evidence_stale", `evidence is ${-ageMs} ms in the future`);
  if (ageMs > EVIDENCE_MAX_AGE_MS) throw deny("evidence_stale", `evidence is ${ageMs} ms old (limit ${EVIDENCE_MAX_AGE_MS})`);
  return Math.max(0, ageMs);
}

/**
 * The SDK's identity cache for one pass. The SDK's default arms a timer per entry for its TTL (up to 300 s), and a
 * pending timer keeps a Compute sandbox running after the response; a sandbox lasts one request, so a plain map with
 * the same expiry check does the job.
 */
export class RequestIdentityCache {
  constructor() {
    this.entries = new Map();
  }

  get(domain) {
    const entry = this.entries.get(domain);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAt) {
      this.entries.delete(domain);
      return null;
    }
    return entry.result;
  }

  put(domain, result) {
    this.entries.delete(domain);
    const expiresAt = result.expiry().getTime();
    if (result.dnsTTL <= 0 || !Number.isFinite(expiresAt) || expiresAt <= Date.now()) return;
    this.entries.set(domain, { result, expiresAt });
  }

  evict(domain) {
    this.entries.delete(domain);
  }
}

/**
 * Builds the SDK stack for one verification pass, all of it new: the managed log registry (with its own checkpoint
 * store), the identity cache, and the identity verifier with the route's trustedEntities.
 */
export async function createIdentityStack({ transport, budget, trustedEntities }) {
  const logRegistry = await createDnsidManagedVerificationRegistry({
    resourceFetcher: transport.resourceFetcher,
    signal: budget.signal
  });
  return createIdentityVerifier(
    { verification: { dnssecMode: "auto", trustedEntities: trustedEntities.map(entry => ({ ...entry })) } },
    { dnsResolver: transport.dnsResolver, fetchJson: transport.jsonFetcher, logRegistry, cache: new RequestIdentityCache() }
  );
}

/** The identity stack under a verify-only HTTP signatures profile. */
export async function createVerificationStack(options) {
  return new HttpSignaturesProfile({
    domain: PROFILE_DOMAIN,
    identityResolver: await createIdentityStack(options),
    httpMessageSignatures: { maxAge: SIGNATURE_MAX_AGE_S, clockSkew: SIGNATURE_CLOCK_SKEW_S }
  });
}

/**
 * Verifies one request against a route's trusted governance. Returns what the origin is told; throws an EdgeDenial.
 * `createStack` is createVerificationStack, or a stub in unit tests.
 */
export async function decide(request, { transport, budget, trustedEntities, now = () => Date.now(), createStack = createVerificationStack }) {
  if (trustedEntities.length === 0) throw deny("config_unavailable", "the route trusts no governance");
  const profile = await createStack({ transport, budget, trustedEntities });

  let identity;
  try {
    identity = await budget.race(profile.verifySignedHttpRequest(request, {
      signal: budget.signal,
      timeoutMs: Math.max(1, budget.remaining())
    }));
  } catch (error) {
    throw classifyWithin(budget, error, transport.failure());
  }

  let governanceId;
  try {
    governanceId = identity.record.governanceId();
  } catch (error) {
    throw deny("identity_unverified", `governance ID unavailable: ${describe(error)}`);
  }
  if (!isTrustedEntity(trustedEntities, governanceId, identity.signingKeyThumbprint)) {
    throw deny("untrusted_governance", `${governanceId} isn't trusted on this route`);
  }

  let evidence;
  try {
    evidence = await budget.race(identity.verifyNonRevocation(new Date(now())));
  } catch (error) {
    throw classifyWithin(budget, error, transport.failure(), "lifecycle_unverified");
  }
  const evidenceAgeMs = evaluateLifecycle(evidence, now());

  return {
    signer: identity.domain,
    governanceId,
    loggedState: evidence.loggedState,
    completenessMode: evidence.completenessMode,
    evidenceAgeMs
  };
}
