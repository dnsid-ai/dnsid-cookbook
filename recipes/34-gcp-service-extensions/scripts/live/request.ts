// One request against a deployment, shown and checked: for trying the edge by hand and for a presenter's demo. It reads
// DEPLOY_OUT, signs (when the step signs) as DNSID_AGENT_ID with the key in DNSID_AGENT_KEY_FILE, sends over TLS pinned
// to the deployment's certificate, prints what it sent and what came back, and says whether that is what the step
// expects. The key and the signature values are never printed.
//
//   node scripts/live/request.ts unsigned            GET /accounts with no signature: the verifier's 403 signature_missing
//   node scripts/live/request.ts signed              a signed GET: Demo Bank's data, for this agent
//   node scripts/live/request.ts tampered            signed for ?view=summary, sent with ?view=everything: 403 signature_invalid
//   node scripts/live/request.ts forged              a signed GET carrying forged x-dnsid-* headers: Demo Bank sees only the
//                                                    verified identity
//   node scripts/live/request.ts claim <agent>       signed with this agent's key while claiming <agent>'s identity: a 403
//                                                    from the verifier
//   node scripts/live/request.ts revoked             a freshly signed GET as DNSID_REVOKED_AGENT_ID, with the key in
//                                                    DNSID_REVOKED_AGENT_KEY_FILE: refused by the verifier with a
//                                                    revocation reason, and that agent's lifecycle evidence (its status
//                                                    document, its authenticated log history), read independently,
//                                                    identifies the revocation (the live tests' deny-revoked judgment)
//   node scripts/live/request.ts status <agent>      <agent>'s lifecycle state from its own DNSid status document (no request
//                                                    to the edge): expected REVOKED
//   node scripts/live/request.ts url GET|HEAD <url>  a signed GET or HEAD to any https URL, for your own API: prints the
//                                                    answer (status and the start of the body), expects nothing of it.
//                                                    Over TLS pinned to the deployment's certificate when DEPLOY_OUT is
//                                                    set and the URL is on its endpoint, the system's trust otherwise
//
// Exit codes: 0 the step saw what it expects; 1 it saw something else (printed); 2 an input is missing or invalid.

import { readDeployOut, pinOf, DeployOutError, type DeployOut } from '../lib/deploy-out.ts';
import { describe as describeExchange, isBankData, isVerifierDenial, judgeRevoked } from './cases.ts';
import { h1, MAX_BODY_BYTES, type Exchange, type RequestSpec, type Target } from './http.ts';
import { checkAgentId, createSigner, loadKeyProvider, SignerError, type Signer } from './signer.ts';
import { readAgentStatus, readLifecycleEvidence, type AgentStatus, type LifecycleEvidence } from './status.ts';

export const STEPS = ['unsigned', 'signed', 'tampered', 'forged', 'claim', 'revoked', 'status', 'url'] as const;
export type Step = (typeof STEPS)[number];

/** The forged identity a `forged` request carries; Demo Bank must never see it. */
export const FORGED_IDENTITY = 'forged-identity.invalid';

export interface StepOptions {
  /** Required for every step but `url`. */
  readonly out?: DeployOut;
  /** For `url`: the method and the URL. */
  readonly method?: string;
  readonly url?: string;
  /** For `url` off the deployment: how it is sent (the system's trust); `fetch` when absent. */
  readonly fetchUrl?: (url: string, init: { method: string; headers: [string, string][] }) => Promise<Exchange>;
  /** For the signing steps: this agent and its key file. */
  readonly agent?: string;
  readonly keyFile?: string;
  /** For `claim` and `status`: the other agent. */
  readonly other?: string;
  /** For `revoked`: the revoked agent and its key file. */
  readonly revokedAgent?: string;
  readonly revokedKeyFile?: string;
  readonly send?: (target: Target, spec: RequestSpec) => Promise<Exchange>;
  readonly agentStatus?: (domain: string) => Promise<AgentStatus>;
  readonly lifecycle?: (domain: string) => Promise<LifecycleEvidence>;
}

export interface Shown {
  readonly lines: string[];
  readonly ok: boolean;
}

export class RequestInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RequestInputError';
  }
}

function targetOf(out: DeployOut): Target {
  const url = new URL(out.endpoint);
  return { host: url.hostname, port: url.port === '' ? 443 : Number(url.port), pin: pinOf(out) };
}

function bankCaller(e: Exchange): { verifiedDomain?: unknown; governanceId?: unknown } | undefined {
  try {
    return (JSON.parse(e.body) as { caller?: { verifiedDomain?: unknown; governanceId?: unknown } }).caller;
  } catch {
    return undefined;
  }
}

/** The account IDs Demo Bank listed: its own account policy's answer for this caller. */
function bankAccounts(e: Exchange): string[] {
  try {
    const accounts = (JSON.parse(e.body) as { accounts?: unknown }).accounts;
    return Array.isArray(accounts) ? accounts.map((a) => String((a as { id?: unknown })?.id)) : [];
  } catch {
    return [];
  }
}

/** What came back, in a few lines: never a request header. */
function answer(e: Exchange): string[] {
  if (e.error !== undefined) return [`← no HTTP answer (${e.error})`];
  const lines = [`← ${e.status} in ${e.ms} ms${e.headers['cache-control'] === undefined ? '' : `, cache-control: ${e.headers['cache-control']}`}`];
  if (isBankData(e)) {
    const caller = bankCaller(e);
    lines.push(`  Demo Bank (synthetic data) served the request for: ${String(caller?.verifiedDomain)} (governance ${String(caller?.governanceId)})`);
    const accounts = bankAccounts(e);
    if (accounts.length > 0) lines.push(`  Demo Bank's own account policy lists this agent's accounts only: ${accounts.join(', ')}`);
  } else if (isVerifierDenial(e)) {
    lines.push(`  refused by the verifier: ${e.body}`);
  } else {
    lines.push(`  ${describeExchange(e)}`);
  }
  return lines;
}

async function signerFor(options: StepOptions, which: 'agent' | 'revoked' = 'agent'): Promise<Signer> {
  const [idName, keyName, id, keyFile] =
    which === 'agent'
      ? ['DNSID_AGENT_ID', 'DNSID_AGENT_KEY_FILE', options.agent, options.keyFile]
      : ['DNSID_REVOKED_AGENT_ID', 'DNSID_REVOKED_AGENT_KEY_FILE', options.revokedAgent, options.revokedKeyFile];
  const agent = checkAgentId(idName, id);
  if (keyFile === undefined || keyFile.trim() === '') throw new RequestInputError(`${keyName} is not set`);
  try {
    return await createSigner(agent, await loadKeyProvider(keyFile));
  } catch (error) {
    throw new RequestInputError(error instanceof SignerError ? error.message : 'the signing key could not be loaded');
  }
}

function otherAgent(options: StepOptions): string {
  try {
    return checkAgentId('the other agent', options.other);
  } catch (error) {
    throw new RequestInputError(error instanceof SignerError ? error.message : 'the other agent is not a domain name');
  }
}

/** `fetch` with the system's trust, the body cut at MAX_BODY_BYTES. */
async function fetchUrl(url: string, init: { method: string; headers: [string, string][] }): Promise<Exchange> {
  const started = performance.now();
  try {
    const res = await fetch(url, { method: init.method, headers: init.headers, redirect: 'manual', signal: AbortSignal.timeout(15_000) });
    const body = Buffer.from(await res.arrayBuffer()).subarray(0, MAX_BODY_BYTES).toString('utf8');
    return { status: res.status, headers: Object.fromEntries(res.headers), body, ms: Math.round(performance.now() - started) };
  } catch (error) {
    const cause = (error as { cause?: { code?: string } }).cause?.code ?? (error as Error).name;
    return { headers: {}, body: '', error: String(cause).slice(0, 160), ms: Math.round(performance.now() - started) };
  }
}

/** `url`: one signed GET or HEAD to any https URL; the answer is shown, not judged. */
async function signedUrl(options: StepOptions): Promise<Shown> {
  const method = options.method?.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') throw new RequestInputError('url needs GET or HEAD');
  let url: URL;
  try {
    url = new URL(options.url ?? '');
  } catch {
    throw new RequestInputError('url needs an https URL');
  }
  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '' || url.hash !== '') throw new RequestInputError('url needs an https URL, with no user, password or fragment');
  const signer = await signerFor(options);
  const headers = await signer.sign(method, url.href);
  const out = options.out;
  const onDeployment = out !== undefined && new URL(out.endpoint).origin === url.origin;
  const e = onDeployment
    ? await (options.send ?? h1)(targetOf(out), { method, path: `${url.pathname}${url.search}`, headers })
    : await (options.fetchUrl ?? fetchUrl)(url.href, { method, headers });
  const lines = [`→ ${method} ${url.href}  (signed as ${signer.domain}${onDeployment ? ", TLS pinned to the deployment's certificate" : ''})`];
  if (e.error !== undefined) return { ok: false, lines: [...lines, `← no HTTP answer (${e.error})`] };
  const body = e.body.length > 300 ? `${e.body.slice(0, 300)}…` : e.body;
  return { ok: true, lines: [...lines, `← ${e.status} in ${e.ms} ms`, ...(body === '' ? [] : [`  ${body.replace(/\s+/g, ' ')}`])] };
}

export async function runStep(step: Step, options: StepOptions): Promise<Shown> {
  if (step === 'url') return signedUrl(options);
  if (options.out === undefined) throw new RequestInputError('DEPLOY_OUT is not set: the deployment record scripts/deploy.sh wrote');
  const out = options.out;
  const send = options.send ?? h1;
  const target = targetOf(out);
  const path = out.protected_path;
  const at = (p: string) => `${out.endpoint}${p}`;
  const verdict = (ok: boolean, expected: string, lines: string[]): Shown => ({
    ok,
    lines: [...lines, ok ? `✓ as expected: ${expected}` : `✗ UNEXPECTED: expected ${expected}`],
  });

  switch (step) {
    case 'unsigned': {
      const e = await send(target, { method: 'GET', path });
      return verdict(isVerifierDenial(e, ['signature_missing']), "the verifier's 403 signature_missing", [`→ GET ${at(path)}  (no signature)`, ...answer(e)]);
    }
    case 'signed': {
      const signer = await signerFor(options);
      const e = await send(target, { method: 'GET', path, headers: await signer.sign('GET', at(path)) });
      const ok = isBankData(e) && bankCaller(e)?.verifiedDomain === signer.domain;
      return verdict(ok, `200 with Demo Bank's data, served for ${signer.domain}`, [`→ GET ${at(path)}  (signed as ${signer.domain})`, ...answer(e)]);
    }
    case 'tampered': {
      const signer = await signerFor(options);
      const headers = await signer.sign('GET', at(`${path}?view=summary`));
      const e = await send(target, { method: 'GET', path: `${path}?view=everything`, headers });
      return verdict(isVerifierDenial(e, ['signature_invalid']), "the verifier's 403 signature_invalid", [
        `→ GET ${at(`${path}?view=everything`)}  (signed as ${signer.domain} for ?view=summary, changed after signing)`,
        ...answer(e),
      ]);
    }
    case 'forged': {
      const signer = await signerFor(options);
      const headers = [...(await signer.sign('GET', at(path))), ['x-dnsid-verified-domain', FORGED_IDENTITY] as const, ['x-dnsid-governance-id', FORGED_IDENTITY] as const];
      const e = await send(target, { method: 'GET', path, headers });
      const ok = isBankData(e) && bankCaller(e)?.verifiedDomain === signer.domain;
      return verdict(ok, `Demo Bank sees ${signer.domain}, not the forged name ${FORGED_IDENTITY}`, [
        `→ GET ${at(path)}  (signed as ${signer.domain}, carrying x-dnsid-verified-domain: ${FORGED_IDENTITY})`,
        ...answer(e),
      ]);
    }
    case 'claim': {
      const signer = await signerFor(options);
      const other = otherAgent(options);
      const headers = await signer.sign('GET', at(path), { claimedDomain: other });
      const e = await send(target, { method: 'GET', path, headers });
      return verdict(isVerifierDenial(e), "a 403 from the verifier", [`→ GET ${at(path)}  (signed with ${signer.domain}'s key, claiming ${other})`, ...answer(e)]);
    }
    case 'revoked': {
      const signer = await signerFor(options, 'revoked');
      const e = await send(target, { method: 'GET', path, headers: await signer.sign('GET', at(path)) });
      const read = options.lifecycle ?? ((domain: string) => readLifecycleEvidence(domain, out.trusted_governance));
      let evidence: LifecycleEvidence | undefined;
      const lines = [`→ GET ${at(path)}  (freshly signed as ${signer.domain}, the revoked agent)`, ...answer(e)];
      if (isVerifierDenial(e)) {
        try {
          evidence = await read(signer.domain);
        } catch (error) {
          const now = new Date().toISOString();
          const reason = `the lifecycle evidence could not be read: ${(error as Error).message}`;
          evidence = { status: { kind: 'unknown', reason, at: now }, log: { kind: 'unknown', reason, at: now } };
        }
        const { status, log } = evidence;
        lines.push(`→ ${signer.domain}'s lifecycle evidence, read here, independently of the edge`);
        lines.push(status.kind === 'state' ? `← its DNSid status document: ${status.state} (read at ${status.at})` : `← its DNSid status document: not read (${status.reason})`);
        lines.push(
          log.kind === 'logged'
            ? `← its authenticated log history: ${log.state}${log.reason ? ` (${log.reason})` : ''}${log.since ? ` since ${log.since}` : ''}, ${log.events} event(s)`
            : `← its authenticated log history: not established (${log.reason})`,
        );
      }
      const judged = judgeRevoked(e, evidence, isBankData(e) && bankCaller(e)?.verifiedDomain === signer.domain);
      if (judged.pass) lines.push(`  ${judged.detail.slice(judged.detail.lastIndexOf(': ') + 2)}`);
      else lines.push(`  ${judged.detail}`);
      return verdict(judged.pass, 'refused by the verifier with a revocation reason, and the lifecycle evidence identifies the revocation', lines);
    }
    case 'status': {
      const other = otherAgent(options);
      const read = options.agentStatus ?? ((domain: string) => readAgentStatus(domain, out.trusted_governance));
      const status = await read(other);
      const line = status.kind === 'state' ? `← ${other}: ${status.state} (its DNSid status document, read at ${status.at})` : `← ${other}: unknown (${status.reason})`;
      return verdict(status.kind === 'state' && status.state === 'REVOKED', `${other} is REVOKED`, [`→ the status document of ${other}`, line]);
    }
  }
}

export async function main(argv: readonly string[], env: Readonly<Record<string, string | undefined>>, print: (line: string) => void): Promise<number> {
  try {
    const step = argv[0];
    if (step === undefined || !(STEPS as readonly string[]).includes(step)) {
      throw new RequestInputError(`usage: node scripts/live/request.ts ${STEPS.filter((s) => s !== 'claim' && s !== 'status' && s !== 'url').join('|')} | claim <agent> | status <agent> | url GET|HEAD <https URL>`);
    }
    if ((step === 'claim' || step === 'status') && argv[1] === undefined) throw new RequestInputError(`${step} needs the other agent's domain`);
    if (step === 'url' && argv.length !== 3) throw new RequestInputError('url needs a method (GET or HEAD) and an https URL');
    const deployOut = env['DEPLOY_OUT']?.trim();
    if ((deployOut === undefined || deployOut === '') && step !== 'url') throw new RequestInputError('DEPLOY_OUT is not set: the deployment record scripts/deploy.sh wrote');
    let out: DeployOut | undefined;
    try {
      out = deployOut === undefined || deployOut === '' ? undefined : readDeployOut(deployOut);
    } catch (error) {
      throw new RequestInputError(error instanceof DeployOutError ? error.message : 'DEPLOY_OUT cannot be read');
    }
    const shown = await runStep(step as Step, {
      ...(out === undefined ? {} : { out }),
      ...(step === 'url' ? { method: argv[1] as string, url: argv[2] as string } : {}),
      ...(env['DNSID_AGENT_ID'] === undefined ? {} : { agent: env['DNSID_AGENT_ID'] }),
      ...(env['DNSID_AGENT_KEY_FILE'] === undefined ? {} : { keyFile: env['DNSID_AGENT_KEY_FILE'] }),
      ...(argv[1] === undefined || step === 'url' ? {} : { other: argv[1] }),
      ...(env['DNSID_REVOKED_AGENT_ID'] === undefined ? {} : { revokedAgent: env['DNSID_REVOKED_AGENT_ID'] }),
      ...(env['DNSID_REVOKED_AGENT_KEY_FILE'] === undefined ? {} : { revokedKeyFile: env['DNSID_REVOKED_AGENT_KEY_FILE'] }),
    });
    for (const line of shown.lines) print(line);
    return shown.ok ? 0 : 1;
  } catch (error) {
    if (error instanceof RequestInputError || error instanceof SignerError) {
      print(`request: ${error.message}`);
      return 2;
    }
    print('request: failed unexpectedly');
    return 1;
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2), process.env, (line) => void process.stdout.write(`${line}\n`));
