// The deployment's effective settings, printed by `node infra/vercel.mjs check` (scripts/deploy.sh).
// Not uploaded: the middleware reads only ENV_SETTINGS (src/config.mjs).

import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

import { ConfigError, ENV_SETTINGS, configFromEnv, servedHosts, validateConfig } from "../src/config.mjs";

// Other DNSID_ variables used by test, signing, and local helper scripts: never deployed to Vercel.
export const SCRIPT_VARIABLES = Object.freeze([
  "DNSID_AGENT_ID", "DNSID_AGENT_KEY_FILE", "DNSID_EDGE_TRUSTED_AGENT", "DNSID_EDGE_UNTRUSTED_AGENT",
  "DNSID_EDGE_REVOKED_AGENT", "DNSID_EDGE_REQUIRE_LOCAL", "DNSID_EDGE_LOG_APPEND", "DNSID_API_KEY", "DNSID_BIN",
  "DNSID_CA_BUNDLE", "DNSID_CONFIG_DIR", "DNSID_DNS_SERVER", "DNSID_DOMAIN", "DNSID_GOVERNANCE_ID",
  "DNSID_LOG_POLICY_URL", "DNSID_PRIVATE_HOSTS", "DNSID_SERVER", "DNSID_REVOKED_AGENT_ID", "DNSID_REVOKED_AGENT_KEY_FILE"
]);

/** Edit distance, for naming the setting a misspelled variable was meant to be. */
function distance(a, b) {
  let row = [...Array(b.length + 1).keys()];
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    row = next;
  }
  return row[b.length];
}

/**
 * The deployment's effective settings from `env`, validated for the "vercel" target: one line per setting, its value
 * and whether it was set or is the default. Throws a ConfigError for an invalid configuration and for any DNSID_
 * variable the recipe doesn't know (a misspelled setting would otherwise be left out silently), naming the nearest
 * setting.
 */
export function effectiveSettings(env) {
  const unknown = Object.keys(env).filter(name => name.startsWith("DNSID_") && !ENV_SETTINGS.includes(name) && !SCRIPT_VARIABLES.includes(name));
  if (unknown.length > 0) {
    const nearest = name => ENV_SETTINGS.reduce((best, known) => distance(name, known) < distance(name, best) ? known : best);
    throw new ConfigError(unknown.map(name => `${name} is not a setting (did you mean ${nearest(name)}?)`).join("; "));
  }
  const config = validateConfig(configFromEnv(env), { target: "vercel" });
  const values = {
    DNSID_TRUSTED_GOVERNANCE: config.trustedEntities.map(entity => entity.governanceId).join(","),
    DNSID_ENTITY_KEY_PINS: config.trustedEntities.flatMap(entity => (entity.entityKeyThumbprints ?? []).map(pin => `${entity.governanceId}=${pin}`)).join(",") || "none",
    DNSID_SIGNATURE_MAX_AGE_SECONDS: config.signature.maxAgeSeconds,
    DNSID_MAX_EVIDENCE_AGE_MS: config.lifecycle.maxEvidenceAgeMs,
    DNSID_DNSSEC_MODE: config.dnssecMode,
    DNSID_ALLOWED_HOSTS: env.DNSID_ALLOWED_HOSTS?.trim() ? servedHosts(env).join(",") : "the deployment's own addresses"
  };
  return ENV_SETTINGS.map(name => `${name}=${values[name]} (${env[name]?.trim() ? "set" : "default"})`);
}

/**
 * What a DNSSEC mode other than auto does in a deployment, or undefined for auto: the SDK 0.37.0 resolvers report
 * every answer's DNSSEC state as UNKNOWN, which `validated` and `required` refuse, so every agent is refused.
 */
export function dnssecNotice(env) {
  const mode = env.DNSID_DNSSEC_MODE?.trim() || "auto";
  return mode === "auto" ? undefined : `DNSID_DNSSEC_MODE=${mode} refuses EVERY agent (403 IDENTITY_UNVERIFIED, DNSSECFailed): `
    + "the SDK's resolvers report DNSSEC as UNKNOWN. The deploy's unsigned check can't show it; unset it to allow agents.";
}

/**
 * The environment variables the uploaded code (api/, src/, demo-bank/ under `root`) reads as `process.env.NAME` or
 * `process.env["NAME"]` that a deployment doesn't set (it sets only ENV_SETTINGS): "NAME (file)" each.
 */
export function unsetVariables(root) {
  const found = new Map();
  for (const folder of ["api", "src", "demo-bank"]) {
    for (const file of readdirSync(path.join(root, folder), { recursive: true }).filter(name => /\.m?js$/.test(name))) {
      const source = readFileSync(path.join(root, folder, file), "utf8");
      for (const [, a, b] of source.matchAll(/process\.env(?:\.(\w+)|\[\s*["'`](\w+)["'`]\s*\])/g)) {
        if (!ENV_SETTINGS.includes(a ?? b) && !found.has(a ?? b)) found.set(a ?? b, path.join(folder, file));
      }
    }
  }
  return [...found].map(([name, file]) => `${name} (${file})`);
}
