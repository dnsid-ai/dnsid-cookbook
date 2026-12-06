// DNSid authorization for RFC 9421 signed requests.
//
// Order of checks (all must pass; any error is a DENY):
//   1. RFC 9421 signature: covered components, `created` window, key in the
//      signer's verified DNSid operational JWKS (HttpSignaturesProfile).
//   2. DNSid identity verification of the signer domain, including the SDK's
//      counterparty acceptance policy (`verification.trustedEntities`).
//   3. Explicit governance check against the requested route's trust list:
//      the configured trustedEntities, or for the internal route only
//      RESTRICTED_GOVERNANCE (defense in depth for step 2, and per route).
//   4. C2SP lifecycle verification (`verifyNonRevocation`): the logged state
//      must be ACTIVE.
//   5. Freshness: the lifecycle evidence must carry a freshness time no older
//      than `lifecycle.maxEvidenceAgeMs` and not in the future.

import { createNodeIdentityVerifier } from "@dnsid-ai/sdk/node";

import {
  createC2spTlogVerificationRegistry,
  createDnsidManagedVerificationRegistry
} from "@dnsid-ai/log-c2sp-tlog";

import { HttpSignaturesProfile } from "@dnsid-ai/http-signatures";

import { RESTRICTED_GOVERNANCE } from "./routes.mjs";

export const DENY_CODES = Object.freeze({
  SIGNATURE_INVALID: "SIGNATURE_INVALID",
  IDENTITY_UNVERIFIED: "IDENTITY_UNVERIFIED",
  GOVERNANCE_REJECTED: "GOVERNANCE_REJECTED",
  NOT_ACTIVE: "NOT_ACTIVE",
  LIFECYCLE_UNVERIFIED: "LIFECYCLE_UNVERIFIED",
  EVIDENCE_STALE: "EVIDENCE_STALE",
  REQUEST_UNSUPPORTED: "REQUEST_UNSUPPORTED",
  ROUTE_NOT_ALLOWED: "ROUTE_NOT_ALLOWED",
  TIMEOUT: "TIMEOUT",
  INTERNAL: "INTERNAL"
});

const RESTRICTED_ENTITIES = Object.freeze([Object.freeze({ governanceId: RESTRICTED_GOVERNANCE })]);

// Tolerated clock difference when checking that evidence is not from the future.
const FRESHNESS_FUTURE_SKEW_MS = 5000;
const MAX_REASON_LENGTH = 300;

const IDENTITY_ERROR_CODES = new Set([
  "DNSResolution",
  "DNSSECFailed",
  "RecordNotFound",
  "KeyNotFound",
  "TLSError",
  "HTTPError",
  "KeyAgeExceeded",
  "StatusUnavailable",
  "LogError"
]);

// SDK 0.37.0 reports a revocation or retirement proven by the C2SP log (even
// while the registry status still says ACTIVE) as a LogError: "domain <d> is
// REVOKED" in identity verification, "domain <d> was revoked" in
// verifyNonRevocation. Any other LogError is evidence that couldn't be checked.
const LOG_TERMINAL_STATE = /^domain \S+ (is|was) (revoked|retired)$/i;
const isLogRevocation = error => error?.code === "LogError" && LOG_TERMINAL_STATE.test(error.message);

export function reasonOf(error) {
  const message = error instanceof Error ? error.message : String(error);
  return message.length > MAX_REASON_LENGTH
    ? `${message.slice(0, MAX_REASON_LENGTH)}…`
    : message;
}

export function deny(code, details = {}) {
  return { decision: "DENY", code, ...details };
}

/** Maps an error thrown by signature/identity verification to a deny result. */
export function classifyVerificationError(error) {
  const sdkCode = typeof error?.code === "string" ? error.code : undefined;
  const reason = reasonOf(error);

  if (sdkCode === "CounterpartyNotAccepted") {
    return deny(DENY_CODES.GOVERNANCE_REJECTED, {
      sdkCode,
      governanceId: error.verifiedGovernanceId,
      reason
    });
  }

  if (sdkCode === "StatusNotActive" || isLogRevocation(error)) {
    return deny(DENY_CODES.NOT_ACTIVE, { sdkCode, reason });
  }

  if (sdkCode && IDENTITY_ERROR_CODES.has(sdkCode)) {
    return deny(DENY_CODES.IDENTITY_UNVERIFIED, { sdkCode, reason });
  }

  // SignatureInvalid, RecordInvalid (the HTTP signature parser uses it for
  // malformed Signature/Signature-Input headers), missing headers and anything
  // unclassified are reported as signature failures. Every path is a DENY;
  // the SDK code is logged for troubleshooting.
  return deny(DENY_CODES.SIGNATURE_INVALID, { sdkCode, reason });
}

/**
 * Explicit trustedEntities check, mirroring the SDK acceptance rule: an exact
 * governance ID match and, when pins are configured, a matching
 * record-signing key thumbprint.
 */
export function isTrustedEntity(trustedEntities, governanceId, signingKeyThumbprint) {
  const entry = trustedEntities.find(item => item.governanceId === governanceId);

  if (!entry) {
    return false;
  }

  return !entry.entityKeyThumbprints ||
    entry.entityKeyThumbprints.includes(signingKeyThumbprint);
}

/** Checks lifecycle evidence returned by `verifyNonRevocation()`. */
export function evaluateLifecycle(evidence, { maxEvidenceAgeMs, now = Date.now() }) {
  if (!evidence || typeof evidence !== "object") {
    return deny(DENY_CODES.LIFECYCLE_UNVERIFIED, {
      reason: "no lifecycle evidence returned"
    });
  }

  if (evidence.loggedState !== "ACTIVE") {
    return deny(DENY_CODES.NOT_ACTIVE, {
      loggedState: String(evidence.loggedState),
      reason: `logged lifecycle state is ${evidence.loggedState}`
    });
  }

  const freshness = evidence.freshnessTime;

  if (!(freshness instanceof Date) || Number.isNaN(freshness.getTime())) {
    return deny(DENY_CODES.EVIDENCE_STALE, {
      reason: "lifecycle evidence has no valid freshness time"
    });
  }

  const ageMs = now - freshness.getTime();

  if (ageMs < -FRESHNESS_FUTURE_SKEW_MS) {
    return deny(DENY_CODES.EVIDENCE_STALE, {
      reason: "lifecycle evidence freshness time is in the future"
    });
  }

  if (ageMs > maxEvidenceAgeMs) {
    return deny(DENY_CODES.EVIDENCE_STALE, {
      freshnessAgeMs: ageMs,
      reason: `lifecycle evidence is ${ageMs} ms old (limit ${maxEvidenceAgeMs} ms)`
    });
  }

  return {
    decision: "ALLOW",
    loggedState: evidence.loggedState,
    completenessMode: evidence.completenessMode,
    freshnessTime: freshness.toISOString(),
    freshnessAgeMs: Math.max(0, ageMs)
  };
}

/**
 * Runs the authorization decision against an already-constructed signature
 * verifier. Exported separately so the decision logic can be unit tested
 * without network access.
 *
 * @param {Request} request
 * @param {{ verifySignedHttpRequest(request: Request): Promise<any> }} signatureVerifier
 * @param {ReturnType<import("./config.mjs").validateConfig>} config
 * @param {{ now?: () => number, trustedEntities?: object[] }} [options]
 *   trustedEntities: the requested route's trust list (default: config's).
 */
export async function decide(request, signatureVerifier, config, {
  now = Date.now,
  trustedEntities = config.trustedEntities
} = {}) {
  let identity;

  try {
    identity = await signatureVerifier.verifySignedHttpRequest(request);
  } catch (error) {
    return classifyVerificationError(error);
  }

  let governanceId;

  try {
    governanceId = identity.record.governanceId();
  } catch (error) {
    return deny(DENY_CODES.IDENTITY_UNVERIFIED, {
      signer: identity?.domain,
      reason: `governance ID unavailable: ${reasonOf(error)}`
    });
  }

  if (!isTrustedEntity(trustedEntities, governanceId, identity.signingKeyThumbprint)) {
    return deny(DENY_CODES.GOVERNANCE_REJECTED, {
      signer: identity.domain,
      governanceId,
      reason: "governance ID or entity key is not trusted for this route"
    });
  }

  let evidence;

  try {
    evidence = await identity.verifyNonRevocation(new Date(now()));
  } catch (error) {
    return deny(isLogRevocation(error) ? DENY_CODES.NOT_ACTIVE : DENY_CODES.LIFECYCLE_UNVERIFIED, {
      signer: identity.domain,
      governanceId,
      sdkCode: typeof error?.code === "string" ? error.code : undefined,
      reason: reasonOf(error)
    });
  }

  const lifecycle = evaluateLifecycle(evidence, {
    maxEvidenceAgeMs: config.lifecycle.maxEvidenceAgeMs,
    now: now()
  });

  return { ...lifecycle, signer: identity.domain, governanceId };
}

async function createLogRegistry(config) {
  if (config.logTrust.kind === "dnsid-managed") {
    // Explicit trust decision: the SDK's reviewed DNSid-managed log catalog.
    return createDnsidManagedVerificationRegistry();
  }

  // DNSid Local with its own policy (the local target only).
  return createC2spTlogVerificationRegistry({
    policyDocument: new TextEncoder().encode(config.logTrust.policyText),
    ...(config.transport ? { transport: config.transport } : {}),
    checkpointMaxAge: config.lifecycle.checkpointMaxAgeMs,
    requestTimeoutMs: config.requestTimeoutMs
  });
}

/**
 * The options given to the SDK's identity verifier. Transport settings come
 * only from `config.transport` (the local target); no DNS resolver or JSON
 * fetcher is injected, so the SDK's guarded default transports make every DNS
 * and HTTPS fetch.
 */
export function verifierOptions(config) {
  return {
    ...(config.transport ? { transport: config.transport } : {}),
    verification: {
      dnssecMode: config.dnssecMode,
      trustedEntities: config.trustedEntities.map(entry => ({ ...entry }))
    }
  };
}

/**
 * Builds the SDK verifier stack for a validated configuration. `deps` (the
 * SDK's logRegistry or fetchJson) is for the DNSid Local tests only; the
 * deployment passes none.
 */
export async function createSignatureVerifier(config, deps = {}) {
  const logRegistry = deps.logRegistry ?? await createLogRegistry(config);
  const identityVerifier = await createNodeIdentityVerifier(verifierOptions(config), { ...deps, logRegistry });

  return new HttpSignaturesProfile({
    // Verify-only profile: `domain` names this profile, not a trusted signer.
    domain: config.profileDomain,
    identityResolver: identityVerifier,
    httpMessageSignatures: {
      maxAge: config.signature.maxAgeSeconds,
      clockSkew: config.signature.clockSkewSeconds
    }
  });
}

/**
 * Creates an authorization function for a validated configuration. The route
 * name (src/routes.mjs) chooses the trust list.
 *
 * @returns {Promise<(request: Request, route: string) => Promise<object>>}
 */
export async function createAuthorizer(config, {
  now = Date.now,
  signatureVerifier
} = {}) {
  const verifier = signatureVerifier ?? await createSignatureVerifier(config);

  return async function authorize(request, route) {
    const trustedEntities = route === "internal" ? RESTRICTED_ENTITIES : config.trustedEntities;

    try {
      return await decide(request, verifier, config, { now, trustedEntities });
    } catch (error) {
      return deny(DENY_CODES.INTERNAL, { reason: reasonOf(error) });
    }
  };
}
