// Helpers scripts/deploy.sh and scripts/teardown.sh call for what is awkward in shell: hashing the build context,
// reading the finished build's image digests, the readiness probe over pinned TLS, the inventory, and writing
// DEPLOY_OUT, and validating a --settings file. No dependencies, so nothing has to be installed before a deployment.
//
//   node scripts/lib/deploy-tool.ts fingerprint <dir>
//   node scripts/lib/deploy-tool.ts build-status <build.json>
//   node scripts/lib/deploy-tool.ts build-images <build.json> <verifier-tagged> <origin-tagged>
//   node scripts/lib/deploy-tool.ts output <terraform-output.json> <name>
//   node scripts/lib/deploy-tool.ts cert-fingerprint <cert.pem>
//   node scripts/lib/deploy-tool.ts ready <endpoint> <cert.pem> <fingerprint256> <path> [timeout-ms] [count]
//   node scripts/lib/deploy-tool.ts inventory <listings-dir> <source>
//   node scripts/lib/deploy-tool.ts deploy-out <inputs.json> <path>
//   node scripts/lib/deploy-tool.ts settings <settings.json> <trusted governance list>   (prints the verifier's env)
//   node scripts/lib/deploy-tool.ts governance <trusted governance list>   (prints it normalized, as the verifier reads it)
//   node scripts/lib/deploy-tool.ts owned <name> <project> < show.json   (is each resource in the state this deployment's?)
//   node scripts/lib/deploy-tool.ts sample-api <root>   (exit 0 when <root> builds the sample API as shipped)
//   node scripts/lib/deploy-tool.ts agent   (checks DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, when given, before a deploy)
//   node scripts/lib/deploy-tool.ts confirm <endpoint> <cert.pem> <fingerprint256>   (the deployment's own answers)
//
// Exit codes: 0 done (for `ready`: the verifier denied every one of `count` unsigned requests, sent at once, each on its
// own connection; for `confirm`: every answer was as expected, a signed request's included); 1 not done or invalid
// input, with one line on stderr saying why; 2 usage; 3 (`ready` only) Demo Bank answered an unsigned request: the load
// balancer forwarded it without the authorization policy; 4 (`confirm` only) every answer was as expected, but no
// agent was given, so no signed request was sent.
//
// Only `agent` and `confirm` with an agent load the DNSid SDK (to sign); everything else needs nothing installed.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { request } from 'node:https';
import { join, relative, sep } from 'node:path';

import { PROTECTED_PATH, writeJsonAtomic, parseDeployOut, type DeployOut, type Inventory } from './deploy-out.ts';
import { settingsChanges, settingsFileToEnv, trustedGovernanceFromSetting } from '../../src/settings.ts';
import { inventoryFrom } from './inventory.ts';
import { fingerprintOf, pinnedConnectionOptions } from './pinned-tls.ts';
import { h1, type Exchange, type RequestSpec, type Target } from '../live/http.ts';

export class ToolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ToolError';
  }
}

const readJson = (path: string): unknown => {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new ToolError(`${path} is not readable JSON`);
  }
};

// ---------- the build context ----------

function filesUnder(dir: string): string[] {
  const out: string[] = [];
  const walk = (current: string) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) out.push(path);
      else throw new ToolError(`the build context holds something that is neither a file nor a directory: ${relative(dir, path)}`);
    }
  };
  walk(dir);
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** SHA-256 over every file's relative path and contents, in a fixed order: equal inputs, equal fingerprint. */
export function fingerprint(dir: string): string {
  const hash = createHash('sha256');
  for (const path of filesUnder(dir)) {
    const name = relative(dir, path).split(sep).join('/');
    const content = readFileSync(path);
    hash.update(`${name}\0${content.length}\0`).update(content).update('\0');
  }
  return hash.digest('hex');
}

// ---------- the image build ----------

export const TERMINAL_BUILD_STATUSES = ['SUCCESS', 'FAILURE', 'INTERNAL_ERROR', 'TIMEOUT', 'CANCELLED', 'EXPIRED'] as const;

export function buildStatus(build: unknown): string {
  const status = (build as { status?: unknown } | null)?.status;
  if (typeof status !== 'string' || !/^[A-Z_]+$/.test(status)) throw new ToolError('the build description has no status');
  return status;
}

/**
 * The published images, by digest, from a finished build: both tagged names must be among `results.images`, each with
 * a sha256 digest. The service stage gets `<repository>/<name>@sha256:<digest>`, never a tag.
 */
export function buildImages(build: unknown, verifierTagged: string, originTagged: string): { verifier: string; origin: string } {
  if (buildStatus(build) !== 'SUCCESS') throw new ToolError(`the build did not succeed (${buildStatus(build)})`);
  const images = (build as { results?: { images?: unknown } }).results?.images;
  if (!Array.isArray(images)) throw new ToolError('the build reports no published images');
  const digestOf = (tagged: string): string => {
    const found = images.filter((image: { name?: unknown }) => image?.name === tagged);
    if (found.length !== 1) throw new ToolError(`the build did not publish ${tagged} exactly once`);
    const digest = (found[0] as { digest?: unknown }).digest;
    if (typeof digest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(digest)) throw new ToolError(`the build reports no sha256 digest for ${tagged}`);
    const repository = tagged.replace(/:[^:/]+$/, '');
    return `${repository}@${digest}`;
  };
  return { verifier: digestOf(verifierTagged), origin: digestOf(originTagged) };
}

// ---------- terraform outputs ----------

/** One value from `terraform output -json`. */
export function outputValue(outputs: unknown, name: string): unknown {
  const entry = (outputs as Record<string, { value?: unknown }> | null)?.[name];
  if (entry === undefined || !('value' in entry)) throw new ToolError(`terraform output ${name} is missing`);
  return entry.value;
}

// ---------- readiness ----------

export interface ReadyResult {
  readonly ready: boolean;
  /** Demo Bank answered: the request reached it without the authorization policy being evaluated. */
  readonly bypass: boolean;
  readonly detail: string;
}

/**
 * Demo Bank's own answer: no-store JSON with its `error` or its data (`"bank":"Demo Bank"`). An unsigned request gets one
 * only when the load balancer forwarded it without asking the verifier, as one of Google's front ends did for some
 * minutes after the policy was created on the live deployment of 2026-11-14.
 */
export function isOriginAnswer(cacheControl: string, body: string): boolean {
  if (cacheControl !== 'no-store') return false;
  try {
    const value = JSON.parse(body) as { error?: unknown; bank?: unknown } | null;
    return typeof value === 'object' && value !== null && (typeof value.error === 'string' || value.bank === 'Demo Bank');
  } catch {
    return false;
  }
}

/**
 * One unsigned GET of `endpoint` + `path` over pinned TLS. Ready only when the verifier itself denies it: 403,
 * `Cache-Control: no-store`, body `signature_missing`. A load balancer error, a different denial, a TLS failure (a wrong
 * pin, a name mismatch, a certificate not yet served) or a timeout is not ready; Demo Bank's answer is not ready, and a
 * bypass of the authorization policy.
 */
export function probeReady(endpoint: string, certificatePem: string, fingerprint256: string, path: string, timeoutMs = 10_000): Promise<ReadyResult> {
  const url = new URL(endpoint);
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: ReadyResult) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    let options;
    try {
      options = pinnedConnectionOptions(url.hostname, { certificatePem, fingerprint256 });
    } catch (error) {
      finish({ ready: false, bypass: false, detail: `pin: ${(error as Error).message}` });
      return;
    }
    const req = request({ ...options, port: url.port === '' ? 443 : Number(url.port), method: 'GET', path, agent: false, timeout: timeoutMs }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size <= 4096) chunks.push(chunk);
      });
      res.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8').slice(0, 200);
        const cacheControl = String(res.headers['cache-control'] ?? '');
        const ready = res.statusCode === 403 && cacheControl === 'no-store' && body === 'signature_missing';
        const bypass = !ready && isOriginAnswer(cacheControl, body);
        finish({ ready, bypass, detail: `HTTP ${res.statusCode} cache-control=${JSON.stringify(cacheControl)} body=${JSON.stringify(body.slice(0, 80))}` });
      });
      res.on('error', () => finish({ ready: false, bypass: false, detail: 'the response failed' }));
    });
    req.on('timeout', () => {
      req.destroy();
      finish({ ready: false, bypass: false, detail: `no answer within ${timeoutMs} ms` });
    });
    req.on('error', (error: NodeJS.ErrnoException) => finish({ ready: false, bypass: false, detail: `connection: ${error.code ?? error.name}: ${error.message.slice(0, 160)}` }));
    req.end();
  });
}

/**
 * `count` probes sent at once, each on its own connection, so that they may reach different front ends. Ready only when
 * every one is the verifier's denial; a bypass when any reached Demo Bank. The detail is the first answer that wasn't a
 * denial (a bypass first), or the denial, with the tally.
 */
export async function probeReadyBurst(endpoint: string, certificatePem: string, fingerprint256: string, path: string, timeoutMs = 10_000, count = 1): Promise<ReadyResult> {
  if (!Number.isInteger(count) || count < 1 || count > 64) throw new ToolError('the probe count must be a whole number from 1 to 64');
  const results = await Promise.all(Array.from({ length: count }, () => probeReady(endpoint, certificatePem, fingerprint256, path, timeoutMs)));
  const denied = results.filter((r) => r.ready).length;
  const bypassed = results.filter((r) => r.bypass).length;
  const shown = results.find((r) => r.bypass) ?? results.find((r) => !r.ready) ?? (results[0] as ReadyResult);
  const tally = count === 1 ? '' : ` (${denied}/${count} verifier denials${bypassed > 0 ? `, ${bypassed} answered by Demo Bank` : ''})`;
  return { ready: denied === count, bypass: bypassed > 0, detail: `${shown.detail}${tally}` };
}

// ---------- after the readiness wait: the deployment's own answers ----------

/** A path Demo Bank has no route for, and a host the deployment doesn't serve (RFC 6761 .invalid). */
export const NO_ROUTE_PATH = '/dnsid-readiness-no-route';
export const UNSERVED_HOST = 'unserved-host.invalid';

/** Signs `method url` as the agent: the `Signature-Input` and `Signature` fields (scripts/live/signer.ts). */
export type Sign = (method: string, url: string) => Promise<[string, string][]>;

export interface Confirmation {
  readonly lines: string[];
  readonly failed: number;
  /** Whether a signed request was sent (and so whether the signed checks are among the lines). */
  readonly signed: boolean;
}

const shown = (e: Exchange) => (e.error !== undefined ? e.error : `HTTP ${e.status} cache-control=${JSON.stringify(e.headers['cache-control'] ?? '')} body=${JSON.stringify(e.body.slice(0, 120))}`);
/** The verifier's own denial: 403, no-store, the reason code it decided as the whole body. */
const deniedFor = (reason: string) => (e: Exchange) => e.status === 403 && e.headers['cache-control'] === 'no-store' && e.body === reason;
/** Demo Bank's own JSON answer (no-store), parsed; undefined for anything else. */
function bankAnswer(e: Exchange): Record<string, unknown> | undefined {
  if (e.headers['cache-control'] !== 'no-store' || !String(e.headers['content-type'] ?? '').startsWith('application/json')) return undefined;
  try {
    const value = JSON.parse(e.body) as Record<string, unknown> | null;
    return typeof value === 'object' && value !== null ? value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The answers that show the deployment decides as it should, each told apart by what the verifier or Demo Bank says,
 * never by a bare status: unsigned, a path with no route and a host the deployment doesn't serve are refused by the
 * verifier (signature_missing, before anything else is looked at). With an agent (`sign`): its signed GET of /accounts
 * is served by Demo Bank as that agent (a genuine Demo Bank answer, naming it as the caller), its signed GET of a path
 * with no route reaches Demo Bank and is refused there (not_found), and its request signed for and sent to another host
 * is refused by the verifier (authority_not_served).
 */
export async function confirmDeployment(target: Target, agent?: { domain: string; sign: Sign }, send: (t: Target, s: RequestSpec) => Promise<Exchange> = h1): Promise<Confirmation> {
  const authority = target.port === 443 ? target.host : `${target.host}:${target.port}`;
  const checks: { what: string; spec: () => Promise<RequestSpec>; ok: (e: Exchange) => boolean }[] = [
    { what: 'unsigned GET /accounts: refused by the verifier (signature_missing)', spec: async () => ({ method: 'GET', path: '/accounts' }), ok: deniedFor('signature_missing') },
    { what: `unsigned GET ${NO_ROUTE_PATH}, a path with no route: refused by the verifier (signature_missing)`, spec: async () => ({ method: 'GET', path: NO_ROUTE_PATH }), ok: deniedFor('signature_missing') },
    { what: `unsigned GET /accounts with Host ${UNSERVED_HOST}: refused by the verifier (signature_missing)`, spec: async () => ({ method: 'GET', path: '/accounts', headers: [['Host', UNSERVED_HOST]] }), ok: deniedFor('signature_missing') },
  ];
  if (agent !== undefined) {
    const signed = async (host: string, path: string): Promise<RequestSpec> => ({ method: 'GET', path, headers: [['Host', host], ...(await agent.sign('GET', `https://${host}${path}`))] });
    checks.push(
      {
        what: `GET /accounts signed by ${agent.domain}: served by Demo Bank, as ${agent.domain}`,
        spec: () => signed(authority, '/accounts'),
        ok: (e) => {
          const bank = bankAnswer(e);
          return e.status === 200 && bank?.['bank'] === 'Demo Bank' && Array.isArray(bank['accounts']) && (bank['caller'] as { verifiedDomain?: unknown } | undefined)?.verifiedDomain === agent.domain;
        },
      },
      { what: `GET ${NO_ROUTE_PATH} signed by ${agent.domain}: refused by Demo Bank (not_found)`, spec: () => signed(authority, NO_ROUTE_PATH), ok: (e) => e.status === 404 && bankAnswer(e)?.['error'] === 'not_found' },
      { what: `GET /accounts signed by ${agent.domain} for ${UNSERVED_HOST} and sent with that Host: refused by the verifier (authority_not_served)`, spec: () => signed(UNSERVED_HOST, '/accounts'), ok: deniedFor('authority_not_served') },
    );
  }
  const lines: string[] = [];
  let failed = 0;
  for (const check of checks) {
    const answer = await send(target, { ...(await check.spec()), timeoutMs: 15_000 });
    if (check.ok(answer)) lines.push(`ok: ${check.what}`);
    else {
      failed += 1;
      lines.push(`NOT AS EXPECTED: ${check.what}; got ${shown(answer)}`);
    }
  }
  return { lines, failed, signed: agent !== undefined };
}

/** The agent from DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE (both, or neither: undefined), loaded with the SDK. */
async function agentFromEnv(env: NodeJS.ProcessEnv): Promise<{ domain: string; sign: Sign } | undefined> {
  const id = env['DNSID_AGENT_ID'] || undefined;
  const keyFile = env['DNSID_AGENT_KEY_FILE'] || undefined;
  if (id === undefined && keyFile === undefined) return undefined;
  if (id === undefined || keyFile === undefined) throw new ToolError('DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE go together: set both for the signed check, or neither');
  let signer: typeof import('../live/signer.ts');
  try {
    signer = await import('../live/signer.ts');
  } catch {
    throw new ToolError("the signed check needs the recipe's dependencies: run npm ci first");
  }
  const domain = signer.checkAgentId('DNSID_AGENT_ID', id);
  const s = await signer.createSigner(domain, await signer.loadKeyProvider(keyFile));
  return { domain, sign: (method, url) => s.sign(method, url) };
}

// ---------- the inventory ----------

const LISTING_FILES = {
  forwardingRules: 'forwarding-rules.json',
  httpsProxies: 'target-https-proxies.json',
  httpProxies: 'target-http-proxies.json',
  urlMaps: 'url-maps.json',
  backendServices: 'backend-services.json',
  negs: 'network-endpoint-groups.json',
  policies: 'authz-policies.json',
} as const;

export function inventoryFromDir(dir: string, source: string, takenAt = new Date().toISOString()): Inventory {
  const listings = Object.fromEntries(Object.entries(LISTING_FILES).map(([key, file]) => [key, readJson(join(dir, file))]));
  for (const [key, value] of Object.entries(listings)) {
    if (!Array.isArray(value)) throw new ToolError(`the ${key} listing is not a JSON array`);
  }
  return inventoryFrom(listings as never, source, takenAt);
}

// ---------- DEPLOY_OUT ----------

export interface DeployOutInputs {
  readonly bootstrap: unknown; // terraform output -json, bootstrap stage
  readonly service: unknown; // terraform output -json, service stage
  readonly images: { verifier: string; origin: string };
  readonly inventory: Inventory | { error: string; takenAt: string };
  readonly timing: Record<string, number | string>;
  readonly governance: string;
  /** The deployment's STATE_DIR: the live tests take its lock before they change anything. */
  readonly stateDir?: string;
  /** The verifier's DNSID_ENTITY_KEY_PINS, when the deployment sets any (the governance case changes them with the trust). */
  readonly entityKeyPins?: string;
  /** The verifier's DNSID_EVIDENCE_MAX_AGE_S, when the deployment sets one (the live tests judge evidence age by it). */
  readonly evidenceMaxAgeS?: number;
  /** Why what it describes is not confirmed: the readiness wait has not passed. */
  readonly unconfirmed?: string;
}

const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string' && v.length > 0) : []);

/** Assembles DEPLOY_OUT from the stages' outputs and checks it with the same parser test-live.sh uses. */
export function assembleDeployOut(inputs: DeployOutInputs, writtenAt = new Date().toISOString()): DeployOut {
  const b = (name: string) => outputValue(inputs.bootstrap, name);
  const s = (name: string) => outputValue(inputs.service, name);
  const address = String(s('address'));
  const project = String(b('project_id'));
  const region = String(b('region'));
  const number = String(b('project_number'));
  const certificatePem = String(s('certificate_pem'));
  // The default run.app URLs are disabled; the bypass cases try every form of them: what Cloud Run reports, and the
  // deterministic https://<service>-<project number>.<region>.run.app.
  const runApp = (service: string, uri: unknown, urls: unknown) =>
    [...new Set([...strings([uri]), ...strings(urls), `https://${service}-${number}.${region}.run.app`].map((u) => u.replace(/\/$/, '')))];
  const verifierService = String(s('verifier_service'));
  const originService = String(s('origin_service'));
  const scaling = s('verifier_scaling') as { min?: unknown; max?: unknown };
  const out = {
    version: 1,
    endpoint: String(s('endpoint')),
    protected_path: PROTECTED_PATH,
    address,
    tls: { certificate_pem: certificatePem, fingerprint256: fingerprintOf(certificatePem), not_after: String(s('certificate_not_after')) },
    project,
    region,
    deployment: String(b('deployment_name')),
    trusted_governance: inputs.governance,
    ...(inputs.stateDir === undefined ? {} : { state_dir: inputs.stateDir }),
    ...(inputs.entityKeyPins === undefined ? {} : { entity_key_pins: inputs.entityKeyPins }),
    ...(inputs.evidenceMaxAgeS === undefined ? {} : { evidence_max_age_s: inputs.evidenceMaxAgeS }),
    ...(inputs.unconfirmed === undefined ? {} : { unconfirmed: inputs.unconfirmed }),
    images: inputs.images,
    resources: {
      address: String(b('address_self_link')),
      artifact_repository: String(b('repository_url')),
      build_bucket: String(b('build_bucket')),
      build_service_account: String(b('build_service_account')),
      forwarding_rule: String(s('forwarding_rule')),
      target_https_proxy: String(s('target_https_proxy')),
      url_map: String(s('url_map')),
      ssl_certificate: String(s('ssl_certificate')),
      origin_backend_service: String(s('origin_backend_service')),
      callout_backend_service: String(s('callout_backend_service')),
      origin_neg: String(s('origin_neg')),
      verifier_neg: String(s('verifier_neg')),
      authz_extension: String(s('authz_extension')),
      authz_policy: String(s('authz_policy')),
      verifier_service: verifierService,
      origin_service: originService,
      verifier_service_account: String(s('verifier_service_account')),
      origin_service_account: String(s('origin_service_account')),
    },
    bypass_routes: {
      http: `http://${address}${PROTECTED_PATH}`,
      origin_run_app: runApp(originService, s('origin_uri'), s('origin_urls')),
      verifier_run_app: runApp(verifierService, s('verifier_uri'), s('verifier_urls')),
      dotdot_path: '/dnsid-bypass/..' + PROTECTED_PATH,
    },
    scaling: { verifier: { min: Number(scaling?.min), max: Number(scaling?.max) } },
    inventory: inputs.inventory,
    timing: inputs.timing,
    written_at: writtenAt,
  };
  return parseDeployOut(JSON.stringify(out));
}

// ---------- ownership: is what a stage's state names this deployment's? ----------

/**
 * The resource kinds the stages create, read back from the project before teardown destroys anything (and before an
 * update applies). Each is found by the id in the state, and `state` gives the attributes the provider builds its
 * delete request from (its name and project, and its location or region), as that id gives them: all must agree, and the
 * resource read back must carry that name. `labeled` kinds carry the `dnsid-deployment` label (infra/*\/main.tf,
 * local.labels); the others can't hold labels and are matched by name.
 */
type Kind = { id: RegExp; state: (m: string[], project: string) => Record<string, string>; describe: (m: string[]) => string[]; labeled: boolean };
const global = (collection: string, flag = '--global'): Kind => ({
  id: new RegExp(`^projects/([^/]+)/global/${collection}/([^/]+)$`),
  state: (m) => ({ project: m[1] as string, name: m[2] as string }),
  describe: (m) => ['compute', collection.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`), 'describe', m[2] as string, flag],
  labeled: false,
});
const located = (collection: string, describe: (m: string[]) => string[], labeled: boolean, place = 'location'): Kind => ({
  id: new RegExp(`^projects/([^/]+)/${place === 'region' ? 'regions' : 'locations'}/([^/]+)/${collection}/([^/]+)$`),
  state: (m) => ({ project: m[1] as string, [place]: m[2] as string, name: m[3] as string, ...(collection === 'repositories' ? { repository_id: m[3] as string } : {}) }),
  describe,
  labeled,
});
const OWNED_KINDS: Record<string, Kind> = {
  google_compute_global_address: { ...global('addresses'), labeled: true },
  google_artifact_registry_repository: located('repositories', (m) => ['artifacts', 'repositories', 'describe', m[3] as string, `--location=${m[2]}`], true),
  google_storage_bucket: { id: /^()([a-z0-9][a-z0-9._-]+)$/, state: (m, project) => ({ project, name: m[2] as string }), describe: (m) => ['storage', 'buckets', 'describe', `gs://${m[2]}`], labeled: true },
  google_service_account: {
    id: /^projects\/([^/]+)\/serviceAccounts\/([^/@]+)@\1\.iam\.gserviceaccount\.com$/,
    state: (m) => ({ project: m[1] as string, name: m[0] as string, account_id: m[2] as string, email: `${m[2]}@${m[1]}.iam.gserviceaccount.com` }),
    describe: (m) => ['iam', 'service-accounts', 'describe', `${m[2]}@${m[1]}.iam.gserviceaccount.com`],
    labeled: false,
  },
  google_cloud_run_v2_service: located('services', (m) => ['run', 'services', 'describe', m[3] as string, `--region=${m[2]}`], true),
  google_compute_region_network_endpoint_group: located('networkEndpointGroups', (m) => ['compute', 'network-endpoint-groups', 'describe', m[3] as string, `--region=${m[2]}`], false, 'region'),
  google_compute_backend_service: global('backendServices'),
  google_compute_url_map: global('urlMaps'),
  google_compute_ssl_certificate: global('sslCertificates'),
  google_compute_target_https_proxy: global('targetHttpsProxies'),
  google_compute_global_forwarding_rule: { ...global('forwardingRules'), labeled: true },
  google_network_services_authz_extension: located('authzExtensions', (m) => ['service-extensions', 'authz-extensions', 'describe', m[3] as string, `--location=${m[2]}`], true),
  google_network_security_authz_policy: located('authzPolicies', (m) => ['network-security', 'authz-policies', 'describe', m[3] as string, `--location=${m[2]}`], true),
};
/** Kept in the project by teardown (the enabled APIs) or never in it (keys and the certificate, made by Terraform). */
const NOT_IN_PROJECT = new Set(['google_project_service', 'tls_private_key', 'tls_self_signed_cert', 'random_password']);
/** The grants, and the kind of resource each is on (the state attribute naming it). */
const GRANTS: Record<string, { on: string; attribute: string }> = {
  google_artifact_registry_repository_iam_member: { on: 'google_artifact_registry_repository', attribute: 'repository' },
  google_storage_bucket_iam_member: { on: 'google_storage_bucket', attribute: 'bucket' },
};

export interface StateResource {
  readonly address: string;
  readonly type: string;
  readonly values: Record<string, unknown>;
}

/** The managed resources in `terraform show -json` output. */
export function stateResources(show: unknown): StateResource[] {
  const root = (show as { values?: { root_module?: { resources?: unknown } } } | null)?.values?.root_module?.resources;
  if (root === undefined) return [];
  if (!Array.isArray(root)) throw new ToolError('terraform show -json has no resource list');
  return (root as { address?: unknown; mode?: unknown; type?: unknown; values?: unknown }[])
    .filter((r) => r.mode === 'managed')
    .map((r) => ({ address: String(r.address), type: String(r.type), values: (r.values ?? {}) as Record<string, unknown> }));
}

/** What `describe` found: the resource's JSON, `gone` (it no longer exists) or an error message. */
export type Described = { readonly found: Record<string, unknown> } | { readonly gone: true } | { readonly error: string };

const last = (value: unknown) => String(value ?? '').split('/').pop() as string;

/**
 * One line per resource in the state: `ok`, `gone`, `kept` or a problem. A problem is a resource that is not this
 * deployment's (another project, another name in its id or in the attributes destroy acts on, no label, a kind the
 * stages never create) or one that can't be read. The grants are checked from the state: each must be on a repository
 * or bucket in the same state that passed these checks, in the deployment's project, to its build identity.
 */
export function ownership(resources: readonly StateResource[], name: string, project: string, describe: (args: string[]) => Described): { lines: string[]; problems: number } {
  const lines: string[] = [];
  let problems = 0;
  const ours = (n: unknown) => typeof n === 'string' && (n === name || n.startsWith(`${name}-`));
  const problem = (r: StateResource, why: string) => {
    problems += 1;
    lines.push(`${r.address}: NOT THIS DEPLOYMENT'S: ${why}`);
  };
  // What passed, by kind: the name (or repository id) of each, so a grant can be matched to its resource.
  const passed = new Map<string, { target: string; values: Record<string, unknown> }[]>();
  const check = (r: StateResource): string | undefined => {
    const kind = OWNED_KINDS[r.type] as Kind | undefined;
    if (kind === undefined) return `${r.type} is not a kind of resource this deployment creates`;
    const id = String(r.values['id'] ?? '');
    const m = kind.id.exec(id);
    if (!m || (r.type !== 'google_storage_bucket' && m[1] !== project)) return `its id ${id} is not a ${r.type} in project ${project}`;
    const target = m[m.length - 1] as string;
    if (!ours(target)) return `its id names ${target}`;
    // Destroy acts on these attributes, not on the id: each must be what the id says.
    for (const [attribute, expected] of Object.entries(kind.state(m, project))) {
      const actual = r.values[attribute];
      // A location, a region, and a repository's name may be given in full (projects/…/locations/<location>/…).
      const full = attribute === 'location' || attribute === 'region' || (attribute === 'name' && r.type === 'google_artifact_registry_repository');
      const same = full ? last(actual) === expected : actual === expected;
      if (!same) return `its ${attribute} in the state is ${actual === undefined ? 'missing' : String(actual)}, not ${expected} (destroy acts on it)`;
    }
    const read = describe(kind.describe(m));
    if ('gone' in read) {
      lines.push(`${r.address}: gone (no longer in the project)`);
      passed.set(r.type, [...(passed.get(r.type) ?? []), { target, values: r.values }]);
      return undefined;
    }
    if ('error' in read) return `it could not be read: ${read.error}`;
    const live = read.found as { name?: unknown; email?: unknown; labels?: unknown; selfLink?: unknown; metadata?: { name?: unknown; labels?: unknown } };
    const liveName = last(live.metadata?.name ?? live.email ?? live.name).replace(/@.*$/, '');
    const labels = (live.metadata?.labels ?? live.labels ?? {}) as Record<string, unknown>;
    const liveProject = /\/projects\/([^/]+)\//.exec(String(live.selfLink ?? ''))?.[1];
    if (liveName !== target.replace(/@.*$/, '')) return `the project's resource is named ${liveName || 'nothing'}, not ${target}`;
    if (liveProject !== undefined && liveProject !== project) return `the resource read back is in project ${liveProject}, not ${project}`;
    if (kind.labeled && labels['dnsid-deployment'] !== name) return `${target} does not carry the label dnsid-deployment=${name}`;
    lines.push(`${r.address}: ok (${target}${kind.labeled ? `, labeled dnsid-deployment=${name}` : ''})`);
    passed.set(r.type, [...(passed.get(r.type) ?? []), { target, values: r.values }]);
    return undefined;
  };
  const serviceAccount = `serviceAccount:${name}-build@${project}.iam.gserviceaccount.com`;
  for (const r of resources) {
    if (NOT_IN_PROJECT.has(r.type)) lines.push(`${r.address}: kept or not in the project`);
    else if (!(r.type in GRANTS)) {
      const why = check(r);
      if (why !== undefined) problem(r, why);
    }
  }
  for (const r of resources.filter((x) => x.type in GRANTS)) {
    const grant = GRANTS[r.type] as { on: string; attribute: string };
    const parent = last(r.values[grant.attribute]);
    const on = (passed.get(grant.on) ?? []).find((p) => p.target === parent);
    const where = r.values['location'] === undefined || on === undefined || last(r.values['location']) === last(on.values['location']);
    if (on === undefined) problem(r, `a grant on ${parent || 'nothing'}, which is not a resource of this state read back as this deployment's`);
    else if (!where || (r.values['project'] !== undefined && r.values['project'] !== project)) problem(r, `a grant on ${parent} in another project or location`);
    else if (r.values['member'] !== serviceAccount) problem(r, `a grant on ${parent} to ${String(r.values['member'])}`);
    else lines.push(`${r.address}: ok (a grant on ${parent} to its build identity, checked from the state)`);
  }
  return { lines, problems };
}

/** `gcloud … describe … --format=json`: a NOT_FOUND (or a disabled API, so none can exist) is `gone`. */
function gcloudDescribe(project: string): (args: string[]) => Described {
  return (args) => {
    const run = spawnSync('gcloud', ['--quiet', '--verbosity=error', ...args, `--project=${project}`, '--format=json'], { encoding: 'utf8', timeout: 120_000 });
    if (run.status === 0) {
      try {
        return { found: JSON.parse(run.stdout) as Record<string, unknown> };
      } catch {
        return { error: 'gcloud did not return JSON' };
      }
    }
    const error = (run.stderr ?? '').trim().split('\n')[0] ?? '';
    if (/NOT_FOUND|not found|was not found|does not exist|404|has not been used|is disabled|SERVICE_DISABLED/.test(error)) return { gone: true };
    return { error: error.slice(0, 200) || 'gcloud failed' };
  };
}

/**
 * Whether ROOT builds the sample API as shipped: cloudbuild.yaml builds demo-bank/, and Demo Bank's built files are the
 * ones this version ships (SAMPLE_API_SHA256, over their names and contents). An adapted copy is not the sample.
 */
export const SAMPLE_API_FILES = ['demo-bank/Dockerfile', 'demo-bank/.dockerignore', 'demo-bank/package.json', 'demo-bank/server.ts'];
export const SAMPLE_API_SHA256 = 'a1aebf8f6e278feca83179add2b730280981f7460e3a9166157a6ceb55c7f604';
export function sampleApiDigest(root: string): string {
  const hash = createHash('sha256');
  for (const file of SAMPLE_API_FILES) {
    const content = readFileSync(join(root, file));
    hash.update(`${file}\0${content.length}\0`).update(content).update('\0');
  }
  return hash.digest('hex');
}
export function isSampleApi(root: string): boolean {
  try {
    return /- id: build-origin\n(?:(?!\s*- id:).*\n)*?\s+- demo-bank\n/.test(readFileSync(join(root, 'cloudbuild.yaml'), 'utf8')) && sampleApiDigest(root) === SAMPLE_API_SHA256;
  } catch {
    return false;
  }
}

// ---------- the command line ----------

async function main(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  const say = (line: string) => process.stdout.write(`${line}\n`);
  switch (command) {
    case 'fingerprint': {
      const [dir] = args;
      if (dir === undefined || !statSync(dir).isDirectory()) return usage();
      say(fingerprint(dir));
      return 0;
    }
    case 'build-status': {
      if (args.length !== 1) return usage();
      say(buildStatus(readJson(args[0] as string)));
      return 0;
    }
    case 'build-images': {
      if (args.length !== 3) return usage();
      say(JSON.stringify(buildImages(readJson(args[0] as string), args[1] as string, args[2] as string)));
      return 0;
    }
    case 'output': {
      if (args.length !== 2) return usage();
      const value = outputValue(readJson(args[0] as string), args[1] as string);
      say(typeof value === 'string' ? value : JSON.stringify(value));
      return 0;
    }
    case 'cert-fingerprint': {
      if (args.length !== 1) return usage();
      say(fingerprintOf(readFileSync(args[0] as string, 'utf8')));
      return 0;
    }
    case 'ready': {
      const [endpoint, certFile, pin, path, timeout, count] = args;
      if (endpoint === undefined || certFile === undefined || pin === undefined || path === undefined || args.length > 6) return usage();
      const result = await probeReadyBurst(endpoint, readFileSync(certFile, 'utf8'), pin, path, timeout === undefined ? 10_000 : Number(timeout), count === undefined ? 1 : Number(count));
      (result.ready ? process.stdout : process.stderr).write(`${result.detail}\n`);
      return result.ready ? 0 : result.bypass ? 3 : 1;
    }
    case 'inventory': {
      if (args.length !== 2) return usage();
      say(JSON.stringify(inventoryFromDir(args[0] as string, args[1] as string)));
      return 0;
    }
    case 'deploy-out': {
      if (args.length !== 2) return usage();
      const inputs = readJson(args[0] as string) as DeployOutInputs;
      writeJsonAtomic(args[1] as string, assembleDeployOut(inputs));
      return 0;
    }
    case 'settings': {
      // settings FILE TRUSTED RECORDED-JSON: the merged settings on stdout, each one kept, changed or removed on stderr.
      if (args.length !== 3) return usage();
      const recorded = JSON.parse(args[2] as string) as Record<string, string>;
      const env = settingsFileToEnv(args[0] === '' ? {} : readJson(args[0] as string), args[1] as string, recorded);
      for (const line of settingsChanges(recorded, env)) process.stderr.write(`  ${line}\n`);
      say(JSON.stringify(Object.fromEntries(Object.entries(env).sort())));
      return 0;
    }
    case 'governance': {
      // governance LIST: the list as the verifier reads it at startup (normalized), or why it would refuse it.
      if (args.length !== 1) return usage();
      say(trustedGovernanceFromSetting(args[0]).join(','));
      return 0;
    }
    case 'owned': {
      // owned NAME PROJECT, with `terraform show -json` on stdin: each resource in the state, read back from the project.
      if (args.length !== 2) return usage();
      const result = ownership(stateResources(JSON.parse(readFileSync(0, 'utf8'))), args[0] as string, args[1] as string, gcloudDescribe(args[1] as string));
      for (const line of result.lines) say(`  ${line}`);
      return result.problems === 0 ? 0 : 1;
    }
    case 'sample-api': {
      if (args.length !== 1) return usage();
      return isSampleApi(args[0] as string) ? 0 : 1;
    }
    case 'agent': {
      if (args.length !== 0) return usage();
      const agent = await agentFromEnv(process.env);
      say(agent === undefined ? 'none' : agent.domain);
      return 0;
    }
    case 'confirm': {
      const [endpoint, certFile, pin] = args;
      if (endpoint === undefined || certFile === undefined || pin === undefined || args.length !== 3) return usage();
      const url = new URL(endpoint);
      const target = { host: url.hostname, port: url.port === '' ? 443 : Number(url.port), pin: { certificatePem: readFileSync(certFile, 'utf8'), fingerprint256: pin } };
      const result = await confirmDeployment(target, await agentFromEnv(process.env));
      for (const line of result.lines) say(`  ${line}`);
      return result.failed > 0 ? 1 : result.signed ? 0 : 4;
    }
    default:
      return usage();
  }
}

function usage(): number {
  process.stderr.write('usage: node scripts/lib/deploy-tool.ts fingerprint|build-status|build-images|output|cert-fingerprint|ready|inventory|deploy-out|settings|governance|owned|sample-api|agent|confirm …\n');
  return 2;
}

if (import.meta.main) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  }
}
