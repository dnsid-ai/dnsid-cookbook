// The verifier's security settings beyond the trusted governance list, read from its environment at startup. The
// deployment sets them from `scripts/deploy.sh --settings <file>` (settingsFileToEnv below); each is optional, and absent
// means the default. A value that is out of range or malformed is refused at startup, never replaced by the default.
// One more is required and isn't in the settings file: DNSID_SERVED_AUTHORITIES (servedAuthoritiesFromSetting below),
// which infra/service/main.tf sets to the load balancer's own address.
//
//   DNSID_SERVED_AUTHORITIES      required: <host>[:<port>], comma-separated, the authorities the deployment serves. A
//                                 request whose :authority isn't one of them is refused (authority_not_served), so a
//                                 signature an agent made for another host never verifies here
//   DNSID_ENTITY_KEY_PINS         <governance ID>=<thumbprint>[+<thumbprint>…], comma-separated: RFC 7638 SHA-256
//                                 thumbprints, one of which the signer's current entity key must match
//   DNSID_DNSSEC_MODE             auto (default), validated or required
//   DNSID_SIGNATURE_MAX_AGE_S     1 to 300, default 300: the oldest a signature's `created` may be
//   DNSID_SIGNATURE_CLOCK_SKEW_S  0 to 5, default 5: how far ahead of the clock `created` may be
//   DNSID_EVIDENCE_MAX_AGE_S      1 to 300, default 300: the oldest the lifecycle evidence's freshness time may be
//
// No imports, so scripts/deploy.sh can validate a settings file before anything is installed.

/** The SDK's DNSSECMode values. */
export const DNSSEC_MODES = ['auto', 'validated', 'required'] as const;
export type DnssecMode = (typeof DNSSEC_MODES)[number];

export interface VerifierLimits {
  readonly signatureMaxAgeS: number;
  readonly signatureClockSkewS: number;
  readonly evidenceMaxAgeMs: number;
  readonly dnssecMode: DnssecMode;
}

export const DEFAULT_LIMITS: VerifierLimits = Object.freeze({
  signatureMaxAgeS: 300,
  signatureClockSkewS: 5,
  evidenceMaxAgeMs: 300_000,
  dnssecMode: 'auto',
});

/** Refused settings. The message names the setting, never its value. */
export class SettingsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SettingsError';
  }
}

type Env = Readonly<Record<string, string | undefined>>;

function whole(env: Env, name: string, min: number, max: number, fallback: number): number {
  const value = env[name];
  if (value === undefined) return fallback;
  if (!/^[0-9]{1,4}$/.test(value) || Number(value) < min || Number(value) > max) {
    throw new SettingsError(`${name} must be a whole number from ${min} to ${max}`);
  }
  return Number(value);
}

export function limitsFromEnv(env: Env): VerifierLimits {
  const mode = env['DNSID_DNSSEC_MODE'] ?? 'auto';
  if (!(DNSSEC_MODES as readonly string[]).includes(mode)) throw new SettingsError('DNSID_DNSSEC_MODE must be auto, validated or required');
  return Object.freeze({
    signatureMaxAgeS: whole(env, 'DNSID_SIGNATURE_MAX_AGE_S', 1, 300, DEFAULT_LIMITS.signatureMaxAgeS),
    signatureClockSkewS: whole(env, 'DNSID_SIGNATURE_CLOCK_SKEW_S', 0, 5, DEFAULT_LIMITS.signatureClockSkewS),
    evidenceMaxAgeMs: whole(env, 'DNSID_EVIDENCE_MAX_AGE_S', 1, 300, DEFAULT_LIMITS.evidenceMaxAgeMs / 1000) * 1000,
    dnssecMode: mode as DnssecMode,
  });
}

/** The setting that names the authorities the deployment serves. Required: the verifier won't start without it. */
export const SERVED_AUTHORITIES_SETTING = 'DNSID_SERVED_AUTHORITIES';

/**
 * @authority as RFC 9421 and the SDK derive it from a URL: the lowercased host, and the port only when it isn't the
 * scheme's default (443 for https, which URL parsing drops). The signature stage and DNSID_SERVED_AUTHORITIES both use it.
 */
export function authorityOfUrl(url: URL): string {
  return url.port ? `${url.hostname.toLowerCase()}:${url.port}` : url.hostname.toLowerCase();
}

/**
 * DNSID_SERVED_AUTHORITIES: comma-separated authorities, each a host (a DNS name, an IPv4 address or a bracketed IPv6
 * address) with an optional port, normalized as the signature stage normalizes @authority (authorityOfUrl: `API.Example`
 * and `api.example:443` are both `api.example`). Required, none empty, padded, malformed or repeated; the message names
 * the entry's position, never its value.
 */
export function servedAuthoritiesFromSetting(value: string | undefined): ReadonlySet<string> {
  const name = SERVED_AUTHORITIES_SETTING;
  if (value === undefined) throw new SettingsError(`${name} is required`);
  if (value.trim().length === 0) throw new SettingsError(`${name} is set but empty`);
  const served = new Set<string>();
  value.split(',').forEach((item, index) => {
    const position = `${name} entry ${index + 1}`;
    if (item.length === 0 || item.trim() !== item) throw new SettingsError(`${position} is empty or padded`);
    let url: URL | undefined;
    try {
      url = /^[^\s/?#@\\]+$/.test(item) ? new URL(`https://${item}/`) : undefined;
    } catch {
      url = undefined;
    }
    if (url === undefined || url.hostname === '' || url.pathname !== '/' || url.search !== '' || url.hash !== '' || url.username !== '' || url.password !== '') {
      throw new SettingsError(`${position} is not a host with an optional port`);
    }
    const authority = authorityOfUrl(url);
    if (served.has(authority)) throw new SettingsError(`${position} is a duplicate`);
    served.add(authority);
  });
  return served;
}

// A canonical base64url SHA-256 thumbprint: 43 characters, the last carrying no stray bits (the SDK's own rule).
const THUMBPRINT = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

/** A governance ID as the trust list compares it: lower case, without a trailing dot (as the SDK's normalizeFQDN). */
export const governanceKey = (id: string): string => id.trim().toLowerCase().replace(/\.$/, '');

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
// At least two labels, and a final label that isn't all digits, so an IP address or a single label is refused; no
// `--` in a label's third and fourth characters but an A-label's `xn--` (as the SDK's normalizeFQDN).
const DOMAIN = new RegExp(`^(?=.{1,253}$)(?!(?:.*\\.)?(?!xn)[a-z0-9]{2}--)(?:${LABEL}\\.)+(?=[a-z0-9-]*[a-z])${LABEL}$`);

/**
 * DNSID_TRUSTED_GOVERNANCE as the verifier reads it at startup and scripts/deploy.sh checks it before anything is
 * created (one check for both): comma-separated governance IDs, each normalized by governanceKey (so a trailing dot is
 * accepted), none empty, malformed or repeated. The message names the entry's position, never its value.
 */
export function trustedGovernanceFromSetting(value: string | undefined): string[] {
  if (value === undefined) throw new SettingsError('DNSID_TRUSTED_GOVERNANCE is required');
  if (value.trim().length === 0) throw new SettingsError('DNSID_TRUSTED_GOVERNANCE is set but empty');
  const ids = value.split(',').map((item, index) => {
    if (item.trim() === '') throw new SettingsError(`trusted governance entry ${index + 1} is empty or padded`);
    const id = governanceKey(item);
    if (!DOMAIN.test(id)) throw new SettingsError(`trusted governance entry ${index + 1} is not a domain name`);
    return id;
  });
  ids.forEach((id, index) => {
    if (ids.indexOf(id) !== index) throw new SettingsError(`trusted governance entry ${index + 1} is a duplicate`);
  });
  return ids;
}

/** DNSID_ENTITY_KEY_PINS as governance ID (governanceKey) → thumbprints. The governance policy checks each ID is trusted. */
export function pinsFromSetting(value: string | undefined): ReadonlyMap<string, readonly string[]> {
  const pins = new Map<string, readonly string[]>();
  if (value === undefined) return pins;
  for (const item of value.split(',')) {
    const [governanceId = '', thumbprints = '', extra] = item.trim().split('=');
    const list = thumbprints.split('+');
    const key = governanceKey(governanceId);
    if (extra !== undefined || key === '' || !list.every((t) => THUMBPRINT.test(t)) || new Set(list).size !== list.length || pins.has(key)) {
      throw new SettingsError('DNSID_ENTITY_KEY_PINS must be <governance ID>=<thumbprint>[+<thumbprint>], comma-separated, each governance ID and thumbprint once');
    }
    pins.set(key, list);
  }
  return pins;
}

const FILE_KEYS: Record<string, string> = {
  dnssecMode: 'DNSID_DNSSEC_MODE',
  signatureMaxAgeSeconds: 'DNSID_SIGNATURE_MAX_AGE_S',
  signatureClockSkewSeconds: 'DNSID_SIGNATURE_CLOCK_SKEW_S',
  evidenceMaxAgeSeconds: 'DNSID_EVIDENCE_MAX_AGE_S',
};
const PINS_ERROR = 'entityKeyPins must map governance IDs to lists of thumbprints (or null to remove them)';

/**
 * `scripts/deploy.sh --settings <file>`: `{"entityKeyPins": {"<governance ID>": ["<thumbprint>", …]}, "dnssecMode",
 * "signatureMaxAgeSeconds", "signatureClockSkewSeconds", "evidenceMaxAgeSeconds"}`, every key optional, no others.
 * Starts from `recorded` (the deployment's current settings, as environment) and changes only what the file gives: a
 * setting set to null is removed (back to its default), as is a governance ID's pins set to null, or every pin with
 * `"entityKeyPins": null`. Returns the verifier's environment, validated the way the verifier validates it at startup;
 * `trusted` is DNSID_TRUSTED_GOVERNANCE, checked as the verifier checks it, and every pinned governance ID must be in it.
 */
export function settingsFileToEnv(settings: unknown, trusted: string, recorded: Readonly<Record<string, string>> = {}): Record<string, string> {
  if (typeof settings !== 'object' || settings === null || Array.isArray(settings)) throw new SettingsError('the settings file must hold a JSON object');
  const env: Record<string, string> = { ...recorded };
  for (const [key, value] of Object.entries(settings)) {
    if (key === 'entityKeyPins') {
      if (value !== null && (typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0)) throw new SettingsError(PINS_ERROR);
      const pins = new Map(value === null ? [] : pinsFromSetting(env['DNSID_ENTITY_KEY_PINS']));
      for (const [id, list] of Object.entries(value ?? {})) {
        if (list === null) pins.delete(governanceKey(id));
        else if (Array.isArray(list) && list.length > 0 && list.every((t) => typeof t === 'string')) pins.set(governanceKey(id), list);
        else throw new SettingsError(PINS_ERROR);
      }
      if (pins.size === 0) delete env['DNSID_ENTITY_KEY_PINS'];
      else env['DNSID_ENTITY_KEY_PINS'] = [...pins].map(([id, list]) => `${id}=${list.join('+')}`).join(',');
    } else if (key in FILE_KEYS) {
      if (value === null) delete env[FILE_KEYS[key] as string];
      else if (typeof value === 'string' || typeof value === 'number') env[FILE_KEYS[key] as string] = String(value);
      else throw new SettingsError(`${key} must be a string, a number or null`);
    } else {
      throw new SettingsError(`the settings file has an unknown setting: ${key}`);
    }
  }
  const trustedKeys = trustedGovernanceFromSetting(trusted);
  for (const id of pinsFromSetting(env['DNSID_ENTITY_KEY_PINS']).keys()) {
    if (!trustedKeys.includes(id)) throw new SettingsError('entityKeyPins names a governance ID that DNSID_TRUSTED_GOVERNANCE does not trust');
  }
  limitsFromEnv(env);
  return env;
}

/** Each setting as kept, changed or removed between two environments, for the deploy to print before it applies them. */
export function settingsChanges(before: Readonly<Record<string, string>>, after: Readonly<Record<string, string>>): string[] {
  const names = ['DNSID_ENTITY_KEY_PINS', ...Object.values(FILE_KEYS)];
  return names.map((name) => {
    const [was, now] = [before[name], after[name]];
    if (was === now) return `kept ${name}: ${now ?? 'the default'}`;
    return now === undefined ? `removed ${name} (was ${was}; now the default)` : `changed ${name}: ${was ?? 'the default'} -> ${now}`;
  });
}
