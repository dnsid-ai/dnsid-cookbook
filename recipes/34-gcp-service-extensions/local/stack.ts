// LOCAL MODE ONLY. The local request path, in one supervised process on 127.0.0.1:
//
//   client --HTTPS--> local edge (local/edge.ts, a forwarding harness, NOT Google's load balancer)
//                       --ext_proc over gRPC--> verifier (src/service.ts, the production service and pipeline,
//                                                with the DNSid Local backend, local/backend.ts)
//                       --HTTP, only on a continuation--> Demo Bank (demo-bank/server.ts, unchanged)
//
// Each verifier serves only its own edge's authority, `127.0.0.1:<edge port>` (as a deployment's serves only the load
// balancer's address: DNSID_SERVED_AUTHORITIES, src/settings.ts), so a request signed for another host is refused there
// too (authority_not_served). The list is filled once the edge listens; until then the verifier serves no authority.
//
// Two edges run, each with its own verifier: `trusted`, whose verifier trusts DNSid Local's governance, and
// `untrusted`, whose verifier trusts only UNTRUSTED_GOVERNANCE (no identity's), so a valid DNSid Local identity can be
// seen refused for its governance. Both share the same Demo Bank.
//
// `node local/stack.ts <run directory> [<first port>]` runs it with DNSid Local's settings from the environment
// (local/settings.ts; local/recipe.ts starts it so). With a first port, its five listeners take that port and the four
// after it (Demo Bank, the trusted and untrusted verifiers, the trusted and untrusted edges); without one, free ports.
// Once every listener is up it writes `ready.json` in the run directory: the process id,
// the ports and the edges' certificates (no private key). Every component's records go to `stack.jsonl` there, one
// JSON object per line: the verifier's terminal records, Demo Bank's request records and the edges' records, none with
// a header value, a signature or key material. SIGTERM or SIGINT stops everything within the components' grace periods
// and removes `ready.json`. Configuration that DNSid Local didn't supply, or a listener that can't start, ends the
// process with a fixed diagnostic and exit 1 before `ready.json` exists.

import { randomBytes } from 'node:crypto';
import { appendFileSync, existsSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { listen as listenOrigin, type Origin } from '../demo-bank/server.ts';
import { createVerificationRuntime, governancePolicy, type GovernancePolicy, type VerificationBackend } from '../src/identity.ts';
import { createCalloutService, type CalloutService } from '../src/service.ts';
import { dnsidLocalBackend } from './backend.ts';
import { startLocalEdge, type LocalEdge } from './edge.ts';
import { LocalConfigError, localSettingsFromEnvironment } from './settings.ts';

/** The only governance the `untrusted` edge's verifier trusts: a name in the local zone that no identity uses. */
export const UNTRUSTED_GOVERNANCE = 'no-identity-uses-this.test';
export const READY_FILE = 'ready.json';
export const LOG_FILE = 'stack.jsonl';
/** The request path's listeners: Demo Bank, two verifiers, two edges. */
export const STACK_PORTS = 5;

export type Component = 'verifier' | 'origin' | 'edge';
export type StackLog = (component: Component, record: object) => void;

export interface Ready {
  readonly pid: number;
  readonly host: string;
  readonly originPort: number;
  readonly edges: {
    readonly trusted: { readonly port: number; readonly certificatePem: string; readonly verifierPort: number };
    readonly untrusted: { readonly port: number; readonly certificatePem: string; readonly verifierPort: number };
  };
  readonly governanceId: string;
  readonly startedAt: string;
}

export interface LocalStack {
  readonly ready: Omit<Ready, 'pid' | 'startedAt'>;
  stop(): Promise<void>;
}

export interface StackOptions {
  readonly backend: VerificationBackend;
  readonly governance: GovernancePolicy;
  readonly log?: StackLog;
  readonly shutdownGraceMs?: number;
  /**
   * The first of STACK_PORTS consecutive ports: Demo Bank, the trusted and the untrusted verifier, the trusted and the
   * untrusted edge, in that order. Absent: a free port each.
   */
  readonly firstPort?: number;
}

/** Starts Demo Bank, both verifiers and both edges; on a failure, stops whatever had started and rethrows. */
export async function startLocalStack(options: StackOptions): Promise<LocalStack> {
  const host = '127.0.0.1';
  const log: StackLog = options.log ?? (() => {});
  const grace = options.shutdownGraceMs ?? 3_000;
  const port = (index: number) => (options.firstPort === undefined ? 0 : options.firstPort + index);
  const stops: (() => Promise<void>)[] = [];
  const stopAll = async () => {
    // Edges first (no new requests), then the verifiers, then Demo Bank.
    for (const stop of stops.reverse().splice(0)) await stop().catch(() => {});
  };
  try {
    // This stack's own attestation key, shared by its verifiers and Demo Bank only, as Terraform's is in a deployment.
    const attestationKey = randomBytes(32);
    const origin: Origin = await listenOrigin(host, port(0), { attestationKey, log: (record) => log('origin', record), shutdownGraceMs: grace });
    stops.push(() => origin.stop());
    const verifier = async (governance: GovernancePolicy, name: string, at: number, servedAuthorities: Set<string>) => {
      const runtime = createVerificationRuntime({ governance, backend: options.backend, servedAuthorities });
      const service: CalloutService = createCalloutService({
        runtime,
        attestationKey,
        log: (record) => log('verifier', { ...record, verifier: name }),
        shutdownGraceMs: grace,
      });
      stops.push(() => service.shutdown());
      return service.listen(host, at);
    };
    const trustedServes = new Set<string>();
    const untrustedServes = new Set<string>();
    const trustedPort = await verifier(options.governance, 'trusted', port(1), trustedServes);
    const untrustedPort = await verifier(governancePolicy([{ governanceId: UNTRUSTED_GOVERNANCE }]), 'untrusted', port(2), untrustedServes);
    const edge = async (name: string, verifierPort: number, at: number, serves: Set<string>): Promise<LocalEdge> => {
      const started = await startLocalEdge({ name, verifierPort, originPort: origin.port, host, port: at, log: (record) => log('edge', record) });
      stops.push(() => started.stop());
      // The authority a client of this edge sends (scripts/live/http.ts authorityOf): never port 443 here.
      serves.add(`${host}:${started.port}`);
      return started;
    };
    const trusted = await edge('trusted', trustedPort, port(3), trustedServes);
    const untrusted = await edge('untrusted', untrustedPort, port(4), untrustedServes);
    return {
      ready: {
        host,
        originPort: origin.port,
        edges: {
          trusted: { port: trusted.port, certificatePem: trusted.certificatePem, verifierPort: trustedPort },
          untrusted: { port: untrusted.port, certificatePem: untrusted.certificatePem, verifierPort: untrustedPort },
        },
        governanceId: options.governance.entries[0]?.governanceId ?? '',
      },
      stop: stopAll,
    };
  } catch (error) {
    await stopAll();
    throw error;
  }
}

function fail(reason: string): never {
  process.stderr.write(`${JSON.stringify({ severity: 'ERROR', event: 'local_stack_startup_failed', reason })}\n`);
  process.exit(1);
}

async function main(): Promise<void> {
  const runDir = process.argv[2];
  if (runDir === undefined) fail('usage: node local/stack.ts <run directory> [<first port>]');
  const first = process.argv[3];
  const firstPort = first === undefined ? undefined : Number(first);
  if (firstPort !== undefined && (!/^[0-9]{4,5}$/.test(first as string) || firstPort < 1024 || firstPort + STACK_PORTS - 1 > 65_535)) {
    fail('the first port is not a port with four more after it');
  }
  try {
    if (!statSync(runDir).isDirectory()) fail('the run directory is not a directory');
  } catch {
    fail('the run directory does not exist');
  }
  let settings;
  try {
    settings = localSettingsFromEnvironment(process.env);
  } catch (error) {
    fail(error instanceof LocalConfigError ? error.message : 'invalid DNSid Local settings');
  }
  const logFile = join(runDir, LOG_FILE);
  const log: StackLog = (component, record) => appendFileSync(logFile, `${JSON.stringify({ component, at: new Date().toISOString(), ...record })}\n`);
  let stack: LocalStack;
  try {
    stack = await startLocalStack({ backend: dnsidLocalBackend(settings), governance: settings.governance, log, ...(firstPort === undefined ? {} : { firstPort }) });
  } catch {
    fail('a local listener could not start');
  }
  const ready: Ready = { pid: process.pid, ...stack.ready, startedAt: new Date().toISOString() };
  const readyFile = join(runDir, READY_FILE);
  writeFileSync(`${readyFile}.tmp`, `${JSON.stringify(ready, null, 2)}\n`, { mode: 0o600 });
  renameSync(`${readyFile}.tmp`, readyFile);
  process.stdout.write(`${JSON.stringify({ severity: 'INFO', event: 'local_stack_ready', trustedEdge: ready.edges.trusted.port, untrustedEdge: ready.edges.untrusted.port })}\n`);
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    // Its own ready.json, by its exact path, when it is still there.
    if (existsSync(readyFile)) unlinkSync(readyFile);
    stack.stop().then(
      () => {
        process.stdout.write(`${JSON.stringify({ severity: 'INFO', event: 'local_stack_stopped' })}\n`);
        process.exit(0);
      },
      () => process.exit(1),
    );
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (import.meta.main) await main();
