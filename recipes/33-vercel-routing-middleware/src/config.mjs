// Configuration schema for the DNSid Vercel Routing Middleware verifier.
//
// The deployment builds its configuration from the environment
// (configFromEnv: DNSID_TRUSTED_GOVERNANCE, required, and four optional
// settings), for the "vercel" target, and the hosts it serves (servedHosts:
// DNSID_ALLOWED_HOSTS, optional, or Vercel's own variables). DNSid
// Local's settings (its own log policy, DNS server, CA bundle and private
// hosts) are accepted only for the "local" target, which only the local tests
// use.
//
// Security-relevant settings have hard caps. A config file cannot relax
// them, including a test config.

export const TARGETS = Object.freeze(["vercel", "local"]);

export const DNSSEC_MODES = Object.freeze(["auto", "validated", "required"]);

export const LIMITS = Object.freeze({
  signatureMaxAgeSeconds: { min: 1, max: 300, default: 300 },
  signatureClockSkewSeconds: { min: 0, max: 30, default: 5 },
  checkpointMaxAgeMs: { min: 1000, max: 300000, default: 300000 },
  maxEvidenceAgeMs: { min: 1000, max: 300000, default: 300000 },
  requestTimeoutMs: { min: 500, max: 10000, default: 5000 }
});

// Reserved names (RFC 2606 / RFC 6761) are rejected as trust inputs, so a
// placeholder can never be deployed. `.test` is reserved for DNSid Local
// fixtures and is accepted only for the local target.
const DEPLOYED_FORBIDDEN_SUFFIXES = [".example", ".invalid", ".localhost", ".test", ".local"];
const ALWAYS_FORBIDDEN_SUFFIXES = [".example", ".invalid", ".localhost"];

const FQDN_PATTERN =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;

const THUMBPRINT_PATTERN = /^[A-Za-z0-9_-]{43}$/;

const TOP_LEVEL_KEYS = new Set([
  "trustedEntities",
  "profileDomain",
  "logTrust",
  "dnssecMode",
  "signature",
  "lifecycle",
  "requestTimeoutMs",
  "transport"
]);

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "ConfigError";
  }
}

function fail(message) {
  throw new ConfigError(message);
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rejectUnknownKeys(object, allowed, path) {
  for (const key of Object.keys(object)) {
    if (!allowed.has(key)) {
      fail(`${path}: unknown setting "${key}"`);
    }
  }
}

export function normalizeDomain(value, path) {
  if (typeof value !== "string" || value.trim() === "") {
    fail(`${path}: must be a non-empty domain name`);
  }

  const domain = value.trim().toLowerCase().replace(/\.$/, "");

  if (!FQDN_PATTERN.test(domain)) {
    fail(`${path}: "${value}" is not a valid fully qualified domain name`);
  }

  return domain;
}

function checkTrustDomain(domain, path, target) {
  const forbidden = target === "vercel"
    ? DEPLOYED_FORBIDDEN_SUFFIXES
    : ALWAYS_FORBIDDEN_SUFFIXES;

  for (const suffix of forbidden) {
    if (domain.endsWith(suffix)) {
      fail(
        `${path}: "${domain}" uses the reserved suffix "${suffix}", ` +
        `which is not allowed for target "${target}"`
      );
    }
  }
}

function integerSetting(value, limits, path) {
  if (value === undefined) {
    return limits.default;
  }

  if (!Number.isInteger(value) || value < limits.min || value > limits.max) {
    fail(`${path}: must be an integer from ${limits.min} to ${limits.max}`);
  }

  return value;
}

function validateTrustedEntities(value, target) {
  if (value === undefined) {
    fail(
      "trustedEntities: required. List the DNSid governance IDs whose " +
      "identities may access this deployment (DNSID_TRUSTED_GOVERNANCE). Arbitrary ACTIVE " +
      "identities are never accepted."
    );
  }

  if (!Array.isArray(value) || value.length === 0) {
    fail("trustedEntities: must be a non-empty array");
  }

  const seen = new Set();

  return value.map((entry, index) => {
    const path = `trustedEntities[${index}]`;

    if (!isPlainObject(entry)) {
      fail(`${path}: must be an object`);
    }

    rejectUnknownKeys(entry, new Set(["governanceId", "entityKeyThumbprints"]), path);

    const governanceId = normalizeDomain(entry.governanceId, `${path}.governanceId`);
    checkTrustDomain(governanceId, `${path}.governanceId`, target);

    if (seen.has(governanceId)) {
      fail(`${path}.governanceId: duplicate entry "${governanceId}"`);
    }
    seen.add(governanceId);

    const normalized = { governanceId };

    if (entry.entityKeyThumbprints !== undefined) {
      const pins = entry.entityKeyThumbprints;

      if (!Array.isArray(pins) || pins.length === 0) {
        fail(`${path}.entityKeyThumbprints: must be a non-empty array when present`);
      }

      for (const pin of pins) {
        if (typeof pin !== "string" || !THUMBPRINT_PATTERN.test(pin)) {
          fail(
            `${path}.entityKeyThumbprints: each pin must be an unpadded ` +
            "base64url RFC 7638 SHA-256 thumbprint (43 characters)"
          );
        }
      }

      normalized.entityKeyThumbprints = [...pins];
    }

    return normalized;
  });
}

function validateLogTrust(value, target) {
  if (value === "dnsid-managed") {
    return { kind: "dnsid-managed" };
  }

  if (isPlainObject(value)) {
    rejectUnknownKeys(value, new Set(["policyText"]), "logTrust");

    if (target !== "local") {
      fail(
        'logTrust: a custom C2SP policy is supported only for target "local" ' +
        '(DNSid Local). Deployments must use "dnsid-managed".'
      );
    }

    if (typeof value.policyText !== "string" || value.policyText.trim() === "") {
      fail("logTrust.policyText: must contain a C2SP tlog-policy document");
    }

    return { kind: "policy", policyText: value.policyText };
  }

  fail('logTrust: must be "dnsid-managed" or { "policyText": "<C2SP policy>" }');
}

function validateTransport(value, target) {
  if (value === undefined) {
    return undefined;
  }

  if (target !== "local") {
    fail(
      'transport: DNS server, CA bundle and private-address settings are ' +
      'supported only for target "local" (DNSid Local)'
    );
  }

  if (!isPlainObject(value)) {
    fail("transport: must be an object");
  }

  rejectUnknownKeys(
    value,
    new Set(["dnsServer", "caBundlePath", "privateAddressHosts"]),
    "transport"
  );

  const transport = {};

  if (value.dnsServer !== undefined) {
    if (typeof value.dnsServer !== "string" || value.dnsServer === "") {
      fail("transport.dnsServer: must be a non-empty string");
    }
    transport.dnsServer = value.dnsServer;
  }

  if (value.caBundlePath !== undefined) {
    if (typeof value.caBundlePath !== "string" || value.caBundlePath === "") {
      fail("transport.caBundlePath: must be a non-empty string");
    }
    transport.caBundlePath = value.caBundlePath;
  }

  if (value.privateAddressHosts !== undefined) {
    if (
      !Array.isArray(value.privateAddressHosts) ||
      value.privateAddressHosts.some(host => typeof host !== "string" || host === "")
    ) {
      fail("transport.privateAddressHosts: must be an array of host names or suffixes");
    }
    transport.privateAddressHosts = [...value.privateAddressHosts];
  }

  return transport;
}

function deepFreeze(value) {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) {
      deepFreeze(child);
    }
    Object.freeze(value);
  }
  return value;
}

/**
 * Validates a configuration object and returns a normalized, frozen copy.
 *
 * @param {unknown} raw - Parsed configuration.
 * @param {{ target?: "vercel" | "local" }} [options]
 * @throws {ConfigError} when the configuration is missing, malformed or unsafe.
 */
export function validateConfig(raw, { target = "vercel" } = {}) {
  if (!TARGETS.includes(target)) {
    fail(`target must be one of: ${TARGETS.join(", ")}`);
  }

  if (!isPlainObject(raw)) {
    fail("configuration must be a JSON object");
  }

  rejectUnknownKeys(raw, TOP_LEVEL_KEYS, "config");

  const trustedEntities = validateTrustedEntities(raw.trustedEntities, target);

  const profileDomain = normalizeDomain(raw.profileDomain, "profileDomain");

  if (raw.logTrust === undefined) {
    fail('logTrust: required ("dnsid-managed" for deployments)');
  }
  const logTrust = validateLogTrust(raw.logTrust, target);

  const dnssecMode = raw.dnssecMode ?? "auto";
  if (!DNSSEC_MODES.includes(dnssecMode)) {
    fail(`dnssecMode: must be one of ${DNSSEC_MODES.join(", ")}`);
  }

  const signatureRaw = raw.signature ?? {};
  if (!isPlainObject(signatureRaw)) {
    fail("signature: must be an object");
  }
  rejectUnknownKeys(signatureRaw, new Set(["maxAgeSeconds", "clockSkewSeconds"]), "signature");

  const lifecycleRaw = raw.lifecycle ?? {};
  if (!isPlainObject(lifecycleRaw)) {
    fail("lifecycle: must be an object");
  }
  rejectUnknownKeys(lifecycleRaw, new Set(["checkpointMaxAgeMs", "maxEvidenceAgeMs"]), "lifecycle");

  const config = {
    target,
    trustedEntities,
    profileDomain,
    logTrust,
    dnssecMode,
    signature: {
      maxAgeSeconds: integerSetting(
        signatureRaw.maxAgeSeconds,
        LIMITS.signatureMaxAgeSeconds,
        "signature.maxAgeSeconds"
      ),
      clockSkewSeconds: integerSetting(
        signatureRaw.clockSkewSeconds,
        LIMITS.signatureClockSkewSeconds,
        "signature.clockSkewSeconds"
      )
    },
    lifecycle: {
      checkpointMaxAgeMs: integerSetting(
        lifecycleRaw.checkpointMaxAgeMs,
        LIMITS.checkpointMaxAgeMs,
        "lifecycle.checkpointMaxAgeMs"
      ),
      maxEvidenceAgeMs: integerSetting(
        lifecycleRaw.maxEvidenceAgeMs,
        LIMITS.maxEvidenceAgeMs,
        "lifecycle.maxEvidenceAgeMs"
      )
    },
    requestTimeoutMs: integerSetting(
      raw.requestTimeoutMs,
      LIMITS.requestTimeoutMs,
      "requestTimeoutMs"
    )
  };

  const transport = validateTransport(raw.transport, target);
  if (transport) {
    config.transport = transport;
  }

  return deepFreeze(config);
}

// Names the verify-only signature profile, not a trusted signer.
export const PROFILE_DOMAIN = "verifier.dnsid-vercel-middleware.vercel.app";

// The deployment's settings, all read from environment variables.
export const ENV_SETTINGS = Object.freeze([
  "DNSID_TRUSTED_GOVERNANCE",
  "DNSID_ENTITY_KEY_PINS",
  "DNSID_SIGNATURE_MAX_AGE_SECONDS",
  "DNSID_MAX_EVIDENCE_AGE_MS",
  "DNSID_DNSSEC_MODE",
  "DNSID_ALLOWED_HOSTS"
]);

const list = value => (value ?? "").split(",").map(item => item.trim()).filter(Boolean);
// A decimal integer becomes a number; anything else is passed on as text for validateConfig to refuse.
const number = value => /^\d+$/.test(value.trim()) ? Number(value.trim()) : value;

/**
 * The hosts this deployment serves, the only ones the middleware verifies a request for (the signature covers the
 * Host it was made for, so one made for another host would otherwise verify here): DNSID_ALLOWED_HOSTS when set (a
 * custom domain), else the deployment's own addresses as Vercel gives them, VERCEL_URL and
 * VERCEL_PROJECT_PRODUCTION_URL. Empty when neither is known: then every request is refused.
 */
export function servedHosts(env) {
  const given = list(env.DNSID_ALLOWED_HOSTS);
  return given.length ? given.map((host, i) => normalizeDomain(host, `DNSID_ALLOWED_HOSTS[${i}]`))
    : [env.VERCEL_URL, env.VERCEL_PROJECT_PRODUCTION_URL].filter(Boolean).map(host => host.trim().toLowerCase());
}

/**
 * The deployed raw configuration (validated by the middleware for the "vercel" target) from ENV_SETTINGS and
 * nothing else. There is no default trust: without DNSID_TRUSTED_GOVERNANCE the configuration is invalid and every
 * request is refused. An empty optional setting counts as unset.
 */
export function configFromEnv(env) {
  const governance = list(env.DNSID_TRUSTED_GOVERNANCE);
  const pins = new Map();

  for (const pair of list(env.DNSID_ENTITY_KEY_PINS)) {
    const [id, thumbprint, extra] = pair.split("=").map(part => part.trim());
    const entry = governance.find(g => g.toLowerCase().replace(/\.$/, "") === id?.toLowerCase().replace(/\.$/, ""));
    if (!id || !thumbprint || extra !== undefined) fail(`DNSID_ENTITY_KEY_PINS: "${pair}" is not <governanceId>=<thumbprint>`);
    if (!entry) fail(`DNSID_ENTITY_KEY_PINS: "${id}" is not in DNSID_TRUSTED_GOVERNANCE`);
    pins.set(entry, [...(pins.get(entry) ?? []), thumbprint]);
  }

  const raw = {
    trustedEntities: governance.length === 0
      ? undefined
      : governance.map(governanceId => pins.has(governanceId) ? { governanceId, entityKeyThumbprints: pins.get(governanceId) } : { governanceId }),
    profileDomain: PROFILE_DOMAIN,
    logTrust: "dnsid-managed"
  };

  if (env.DNSID_DNSSEC_MODE?.trim()) raw.dnssecMode = env.DNSID_DNSSEC_MODE.trim();
  if (env.DNSID_SIGNATURE_MAX_AGE_SECONDS?.trim()) raw.signature = { maxAgeSeconds: number(env.DNSID_SIGNATURE_MAX_AGE_SECONDS) };
  if (env.DNSID_MAX_EVIDENCE_AGE_MS?.trim()) raw.lifecycle = { maxEvidenceAgeMs: number(env.DNSID_MAX_EVIDENCE_AGE_MS) };

  return raw;
}
