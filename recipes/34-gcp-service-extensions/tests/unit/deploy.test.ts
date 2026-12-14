// scripts/deploy.sh and scripts/teardown.sh, run for real against SIMULATED cloud and Terraform commands
// (tests/support/fake-cli.ts) and a local HTTPS endpoint standing in for the load balancer. Nothing here reaches Google
// Cloud, a Terraform provider or a registry; what is checked is the scripts' own behavior: inputs and defaults, where
// state goes, how authentication is routed, the order of the stages, the bounded waits, DEPLOY_OUT, and what happens
// after a failure at each point (and on a retry, an interruption, or a teardown that can't be confirmed).

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test, type TestContext } from 'node:test';

import { parseDeployOut, readDeployOut } from '../../scripts/lib/deploy-out.ts';
import { ownership, stateResources } from '../../scripts/lib/deploy-tool.ts';
import { deploymentListings, stageOutputs } from '../support/deploy-fixtures.ts';
import { fakeCli, type Call, type FakeCli } from '../support/fake-cli.ts';
import { selfSignedCertificate } from '../support/local-https.ts';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const DEPLOY = join(ROOT, 'scripts/deploy.sh');
const TEARDOWN = join(ROOT, 'scripts/teardown.sh');
const TOKEN = 'test-token-not-a-secret-0123456789';

const BOOTSTRAP_RESOURCES = [
  'google_project_service.required["compute.googleapis.com"]',
  'google_compute_global_address.edge',
  'google_artifact_registry_repository.images',
  'google_storage_bucket.build',
  'google_service_account.build',
  'google_artifact_registry_repository_iam_member.build_writer',
  'google_storage_bucket_iam_member.build_objects',
  'google_storage_bucket_iam_member.build_bucket_reader',
];
/** What a teardown removes from the bootstrap stage: everything in its state but the API enablements, which it keeps. */
const BOOTSTRAP_REMOVED = BOOTSTRAP_RESOURCES.filter((r) => !r.startsWith('google_project_service.'));
/** Every resource infra/service creates, so the ownership check reads back every kind in the state. */
const SERVICE_RESOURCES = [
  'google_cloud_run_v2_service.verifier',
  'google_cloud_run_v2_service.origin',
  'google_service_account.verifier',
  'google_service_account.origin',
  'random_password.attestation_key',
  'google_compute_region_network_endpoint_group.verifier',
  'google_compute_region_network_endpoint_group.origin',
  'google_compute_backend_service.verifier',
  'google_compute_backend_service.origin',
  'google_compute_url_map.edge',
  'tls_private_key.edge',
  'tls_self_signed_cert.edge',
  'google_compute_ssl_certificate.edge',
  'google_compute_target_https_proxy.edge',
  'google_compute_global_forwarding_rule.https',
  'google_network_services_authz_extension.dnsid',
  'google_network_security_authz_policy.dnsid',
];

interface Endpoint {
  port: number;
  cert: string;
  /** What the endpoint answers: the verifier's denial, or the load balancer's 500. */
  mode: 'ready' | 'failing';
  requests: number;
  /** When set, decides per request (1-based count) whether it gets the load balancer's 500 regardless of `mode`. */
  failsAt?: (request: number) => boolean;
  /**
   * When set, decides per request whether Demo Bank answers it (its own 403 for a missing identity): the load balancer
   * forwarded it without the authorization policy, as one of Google's front ends did on 2026-11-14.
   */
  bypassAt?: (request: number) => boolean;
  /** When set, the only path the policy is in force on: elsewhere Demo Bank answers unsigned requests (its not_found). */
  coveredPath?: string;
  /** The agent a signed request is served as (this stand-in checks no signature: the live tests' fixture edge does). */
  agent?: string;
}

async function endpoint(t: TestContext): Promise<Endpoint> {
  const certificate = selfSignedCertificate('127.0.0.1');
  const state: Endpoint = { port: 0, cert: certificate.cert, mode: 'ready', requests: 0 };
  const server: Server = createServer({ key: certificate.key, cert: certificate.cert }, (req, res) => {
    state.requests += 1;
    const bank = (status: number, body: unknown) => {
      res.writeHead(status, { 'cache-control': 'no-store', 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(body));
    };
    const signed = req.headers['signature-input'] !== undefined;
    if (state.mode === 'ready' && (state.bypassAt?.(state.requests) === true || (state.coveredPath !== undefined && req.url !== state.coveredPath))) {
      bank(req.url === '/accounts' ? 403 : 404, { error: req.url === '/accounts' ? 'identity_context_required' : 'not_found' });
    } else if (state.mode === 'ready' && signed && req.headers.host === `127.0.0.1:${state.port}`) {
      if (req.url === '/accounts') bank(200, { bank: 'Demo Bank', synthetic: true, accounts: [], caller: { verifiedDomain: state.agent, governanceId: 'dnsid-sandbox.io' } });
      else bank(404, { error: 'not_found' });
    } else if (state.mode === 'ready' && signed) {
      res.writeHead(403, { 'cache-control': 'no-store' });
      res.end('authority_not_served');
    } else if (state.mode === 'ready' && state.failsAt?.(state.requests) !== true) {
      res.writeHead(403, { 'cache-control': 'no-store' });
      res.end('signature_missing');
    } else {
      res.writeHead(500, { 'content-type': 'text/html' });
      res.end('<html>error</html>');
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  state.port = (server.address() as AddressInfo).port;
  return state;
}

interface World {
  cli: FakeCli;
  home: string;
  stateDir: string;
  deployOut: string;
  ep: Endpoint;
  env: Record<string, string>;
}

async function world(t: TestContext, extra: Record<string, string> = {}): Promise<World> {
  const cli = fakeCli(t);
  const ep = await endpoint(t);
  const home = mkdtempSync(join(tmpdir(), 'deploy-home-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const { bootstrap, service } = stageOutputs(ep.cert, `https://127.0.0.1:${ep.port}`);
  cli.write('outputs-bootstrap.json', JSON.stringify(bootstrap));
  cli.write('outputs-service.json', JSON.stringify(service));
  cli.write('resources-bootstrap', BOOTSTRAP_RESOURCES.join('\n'));
  cli.write('resources-service', SERVICE_RESOURCES.join('\n'));
  const listings = deploymentListings();
  cli.write('listing-compute-forwarding-rules.json', JSON.stringify(listings.forwardingRules));
  cli.write('listing-compute-target-https-proxies.json', JSON.stringify(listings.httpsProxies));
  cli.write('listing-compute-target-http-proxies.json', JSON.stringify(listings.httpProxies));
  cli.write('listing-compute-url-maps.json', JSON.stringify(listings.urlMaps));
  cli.write('listing-compute-backend-services.json', JSON.stringify(listings.backendServices));
  cli.write('listing-compute-network-endpoint-groups.json', JSON.stringify(listings.negs));
  cli.write('listing-network-security-authz-policies.json', JSON.stringify(listings.policies));
  const stateDir = join(home, 'state');
  const env: Record<string, string> = {
    PATH: `${cli.bin}:${process.env['PATH'] ?? ''}`,
    HOME: home,
    TMPDIR: tmpdir(),
    FAKE_CLI_STATE: cli.dir,
    // Reuse the compiled TypeScript across the hundreds of readiness probes in this fixture.
    NODE_COMPILE_CACHE: join(home, 'node-cache'),
    GOOGLE_CLOUD_PROJECT: 'sandbox-project-1',
    STATE_DIR: stateDir,
    DEPLOY_OUT: join(home, 'out', 'deploy.json'),
    GOOGLE_OAUTH_ACCESS_TOKEN: TOKEN,
    ...extra,
  };
  return { cli, home, stateDir, deployOut: env['DEPLOY_OUT'] as string, ep, env };
}

interface Ran {
  code: number | null;
  signal: NodeJS.Signals | null;
  out: string;
}

function run(script: string, env: Record<string, string>, options: { cwd?: string; killWhen?: () => boolean; args?: string[] } = {}): Promise<Ran> {
  return new Promise((resolve) => {
    const child = spawn('bash', [script, ...(options.args ?? [])], { cwd: options.cwd ?? tmpdir(), env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (chunk: Buffer) => (out += chunk.toString('utf8')));
    child.stderr.on('data', (chunk: Buffer) => (out += chunk.toString('utf8')));
    let timer: NodeJS.Timeout | undefined;
    if (options.killWhen) {
      timer = setInterval(() => {
        if (options.killWhen?.()) {
          clearInterval(timer);
          child.kill('SIGTERM');
        }
      }, 20);
    }
    // One simulated deployment can run 360 rounds of 8 real TLS probes in separate Node
    // processes. Bound the harness independently of the deployment's simulated 1800 s deadline.
    const guard = setTimeout(() => child.kill('SIGKILL'), script === DEPLOY ? 180_000 : 60_000);
    child.on('close', (code, signal) => {
      clearTimeout(guard);
      if (timer) clearInterval(timer);
      resolve({ code, signal, out });
    });
  });
}

const deploy = (w: World, env: Record<string, string> = {}, args: string[] = []) => run(DEPLOY, { ...w.env, ...env }, { args });
/** The teardown as automation runs it: not from a terminal, so confirmed with --yes (the preview needs none). */
const teardown = (w: World, env: Record<string, string> = {}, args: string[] = []) => run(TEARDOWN, { ...w.env, ...env }, { args: args.includes('--dry-run') ? args : [...args, '--yes'] });
const gcloud = (calls: Call[]) => calls.filter((c) => c.tool === 'gcloud');
const terraform = (calls: Call[]) => calls.filter((c) => c.tool === 'terraform');
const stateOf = (w: World, stage: string) => {
  const file = join(w.stateDir, stage, 'terraform.tfstate');
  return existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean) : [];
};
const json = (file: string) => JSON.parse(readFileSync(file, 'utf8'));
/** DEPLOY_OUT after a readiness wait that didn't pass: what is deployed, marked unconfirmed, refused by the live tests. */
const unconfirmed = (w: World) => {
  assert.match(json(w.deployOut).unconfirmed, /written before the readiness wait, which has not passed/);
  assert.throws(() => readDeployOut(w.deployOut), /is not confirmed ready/);
  assert.equal(json(join(w.stateDir, 'deployment.json')).phase, 'readiness');
};
/** The lock is a symbolic link to its holder's PID, which existsSync (following it) can't see. */
const locked = (path: string) => lstatSync(path, { throwIfNoEntry: false }) !== undefined;

describe('deploy.sh: inputs, defaults and where things go', () => {
  test('the project is required; a malformed project, region or governance list is refused before anything runs', async (t) => {
    const w = await world(t);
    const cases: [Record<string, string>, RegExp][] = [
      [{ GOOGLE_CLOUD_PROJECT: '' }, /GOOGLE_CLOUD_PROJECT is required/],
      [{ GOOGLE_CLOUD_PROJECT: 'Bad_Project' }, /not a Google Cloud project ID/],
      [{ GOOGLE_CLOUD_REGION: 'Central US' }, /not a Google Cloud region name/],
      [{ DNSID_TRUSTED_GOVERNANCE: '' }, /DNSID_TRUSTED_GOVERNANCE is refused: DNSID_TRUSTED_GOVERNANCE is set but empty/],
      [{ DNSID_TRUSTED_GOVERNANCE: '   ' }, /is set but empty/],
      [{ DNSID_TRUSTED_GOVERNANCE: ' , ' }, /trusted governance entry 1 is empty or padded/],
      [{ DNSID_TRUSTED_GOVERNANCE: 'dnsid-sandbox.io,not a domain' }, /trusted governance entry 2 is not a domain name/],
      [{ DNSID_TRUSTED_GOVERNANCE: '10.0.0.1' }, /trusted governance entry 1 is not a domain name/],
      [{ DNSID_TRUSTED_GOVERNANCE: 'example.org,Example.org.' }, /trusted governance entry 2 is a duplicate/],
    ];
    for (const [env, message] of cases) {
      const r = await deploy(w, env);
      assert.equal(r.code, 2, `${JSON.stringify(env)}: ${r.out}`);
      assert.match(r.out, message);
    }
    assert.deepEqual(w.cli.calls(), []);
    assert.equal(existsSync(w.stateDir), false);
    // What the verifier accepts, the deploy accepts, and uses as the verifier reads it.
    const dotted = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'Example.org.' }, ['--dry-run']);
    assert.equal(dotted.code, 0, dotted.out);
    assert.match(dotted.out, /trusted governance: example\.org\n/);
  });

  test("Node.js outside package.json's engines (^24.22.3) is refused before anything runs", async (t) => {
    const w = await world(t);
    // TEST ONLY: node reports another version.
    const preload = join(w.home, 'node-version.cjs');
    writeFileSync(preload, "Object.defineProperty(process, 'versions', { value: { ...process.versions, node: process.env.FAKE_NODE_VERSION } });\n");
    for (const version of ['24.22.2', '24.9.0', '25.0.0', '26.1.0']) {
      const r = await deploy(w, { NODE_OPTIONS: `--require ${preload}`, FAKE_NODE_VERSION: version });
      assert.equal(r.code, 2, `${version}: ${r.out}`);
      assert.match(r.out, /Node\.js 24\.x, 24\.22\.3 or later, is required/);
    }
    assert.deepEqual(w.cli.calls(), []);
  });

  test('the region defaults to us-central1 and the governance to dnsid-sandbox.io, said before anything is created, and reach both stages', async (t) => {
    const w = await world(t);
    assert.equal('DNSID_TRUSTED_GOVERNANCE' in w.env, false, 'the default is for an absent variable');
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    const notice = r.out.indexOf('TRUST: DNSID_TRUSTED_GOVERNANCE is not set, so this deployment trusts dnsid-sandbox.io:');
    assert.ok(notice >= 0 && notice < r.out.indexOf('New deployment'), r.out);
    assert.match(r.out, /every agent of the shared DNSid sandbox organization/);
    assert.deepEqual(json(join(w.stateDir, 'service/terraform.tfvars.json')).verifier_settings, {});
    assert.deepEqual(json(join(w.stateDir, 'bootstrap/terraform.tfvars.json')), {
      project_id: 'sandbox-project-1',
      region: 'us-central1',
      deployment_name: json(join(w.stateDir, 'deployment.json')).name,
    });
    const service = json(join(w.stateDir, 'service/terraform.tfvars.json'));
    assert.equal(service.region, 'us-central1');
    assert.equal(service.trusted_governance, 'dnsid-sandbox.io');
    assert.match(service.verifier_image, /\/verifier@sha256:[0-9a-f]{64}$/);
    assert.match(service.origin_image, /\/origin@sha256:[0-9a-f]{64}$/);
  });

  test("a copy that doesn't build the sample API as shipped gets no default trust: DNSID_TRUSTED_GOVERNANCE is required", async (t) => {
    const w = await world(t);
    const copy = join(w.home, 'adapted');
    cpSync(ROOT, copy, { recursive: true, filter: (source) => !/\/(node_modules|docs)(\/|$)/.test(source) });
    writeFileSync(join(copy, 'demo-bank/server.ts'), `${readFileSync(join(copy, 'demo-bank/server.ts'), 'utf8')}\n// the customer's own API\n`);
    const adapted = join(copy, 'scripts/deploy.sh');
    for (const args of [[], ['--dry-run']]) {
      const r = await run(adapted, w.env, { args });
      assert.equal(r.code, 2, r.out);
      assert.match(r.out, /DNSID_TRUSTED_GOVERNANCE is required: this copy doesn't build the sample API as shipped/);
      assert.match(r.out, /DNSid shows who an agent is; you decide which agents may call your API/);
    }
    assert.deepEqual(w.cli.calls(), [], 'nothing was called');
    assert.equal(existsSync(w.stateDir), false, 'nothing was created');
    const chosen = await run(adapted, { ...w.env, DNSID_TRUSTED_GOVERNANCE: 'example.org' }, { args: ['--dry-run'] });
    assert.equal(chosen.code, 0, chosen.out);
    assert.match(chosen.out, /trusted governance: example\.org\n/);
  });

  test('given inputs are passed through unchanged', async (t) => {
    const w = await world(t, { GOOGLE_CLOUD_REGION: 'europe-west4', DNSID_TRUSTED_GOVERNANCE: 'dnsid-sandbox.io,example.org' });
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    const service = json(join(w.stateDir, 'service/terraform.tfvars.json'));
    assert.equal(service.region, 'europe-west4');
    assert.equal(service.trusted_governance, 'dnsid-sandbox.io,example.org');
    const submit = gcloud(w.cli.calls()).find((c) => c.args[1] === 'submit');
    assert.ok(submit?.args.includes('--region=europe-west4'));
  });

  test('STATE_DIR and DEPLOY_OUT default outside the repository, under HOME, per project', async (t) => {
    const w = await world(t);
    const env = { ...w.env };
    delete env['STATE_DIR'];
    delete env['DEPLOY_OUT'];
    const r = await run(DEPLOY, env);
    assert.equal(r.code, 0, r.out);
    const dir = join(w.home, '.local/state/dnsid-gcp-service-extensions/sandbox-project-1');
    assert.equal(statSync(dir).mode & 0o777, 0o700);
    parseDeployOut(readFileSync(join(dir, 'deploy-out.json'), 'utf8'));
    assert.ok(existsSync(join(dir, 'bootstrap/terraform.tfstate')));
  });

  test("a file at DEPLOY_OUT that this deployment didn't write is never removed or replaced", async (t) => {
    const w = await world(t);
    mkdirSync(join(w.home, 'out'));
    writeFileSync(w.deployOut, '{"someone":"else"}');
    const r = await deploy(w);
    assert.equal(r.code, 2, r.out);
    assert.match(r.out, /deploy\.json exists and is not this deployment's DEPLOY_OUT/);
    assert.equal(readFileSync(w.deployOut, 'utf8'), '{"someone":"else"}');
    assert.deepEqual(w.cli.calls(), []);
  });

  test('a STATE_DIR inside the integration directory is refused', async (t) => {
    const w = await world(t, { STATE_DIR: join(ROOT, 'docs', 'not-here') });
    const r = await deploy(w);
    assert.equal(r.code, 2);
    assert.match(r.out, /STATE_DIR must be outside the integration's directory/);
    assert.equal(existsSync(join(ROOT, 'docs', 'not-here')), false);
  });
});

describe('deploy.sh: the preview, the update gate and the security settings', () => {
  const PIN = 'us-OdAPVLC_kogmmQhjwkqKyISO8JHgtBoyMozPsDqE';

  test('an unknown option is refused, and --dry-run with --update, before anything runs', async (t) => {
    const w = await world(t);
    for (const args of [['--dryrun'], ['--settings'], ['extra'], ['--dry-run', '--update']]) {
      const r = await deploy(w, {}, args);
      assert.equal(r.code, 2, `${args.join(' ')}: ${r.out}`);
      assert.match(r.out, /usage: scripts\/deploy\.sh|choose either --dry-run or --update/);
    }
    assert.deepEqual(w.cli.calls(), []);
    assert.equal(existsSync(w.stateDir), false);
  });

  test('--dry-run creates nothing and needs only Node.js: no state directory, no login, no cloud or Terraform call; it says what a real run would do', async (t) => {
    const w = await world(t);
    // A PATH with neither gcloud nor Terraform: only Node.js and the shell's own tools.
    const bin = join(w.home, 'bin');
    mkdirSync(bin);
    for (const tool of ['node', 'bash', 'dirname', 'cat', 'mktemp', 'rm']) symlinkSync(realpathSync(spawnSync('bash', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim()), join(bin, tool));
    const r = await deploy(w, { PATH: bin }, ['--dry-run']);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /PREVIEW: nothing was created, changed or sent to Google Cloud/);
    assert.match(r.out, /A real run would CREATE a new deployment:\n  project sandbox-project-1, region us-central1/);
    assert.match(r.out, /trusted governance: dnsid-sandbox\.io \(the quick start's default\)/);
    assert.match(r.out, /TRUST: DNSID_TRUSTED_GOVERNANCE is not set/);
    // What will be created, by name: the service accounts, the grants and the generated keys too.
    for (const named of [/3 grants \(on that repository and bucket only\)/, /2 service accounts holding no roles/, /forwarding rule on 443/, /the attestation key and the\n\s+certificate's private key are generated and kept in the Terraform state/]) assert.match(r.out, named);
    assert.deepEqual(w.cli.calls(), []);
    assert.equal(existsSync(w.stateDir), false);
    assert.equal(existsSync(w.deployOut), false);
  });

  test('the sandbox notice is shown whenever dnsid-sandbox.io is trusted, set or by default, and only then', async (t) => {
    const w = await world(t);
    const named = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.org, DNSid-Sandbox.io' }, ['--dry-run']);
    assert.equal(named.code, 0, named.out);
    assert.match(named.out, /TRUST: DNSID_TRUSTED_GOVERNANCE includes dnsid-sandbox\.io, so this deployment trusts\nevery agent of the shared DNSid sandbox organization/);
    const own = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.org' }, ['--dry-run']);
    assert.equal(own.code, 0, own.out);
    assert.doesNotMatch(own.out, /TRUST:/);
  });

  test('a finished deployment is not changed without --update; --dry-run says it would be an update; --update changes it', async (t) => {
    const w = await world(t);
    assert.equal((await deploy(w)).code, 0);
    const name = json(join(w.stateDir, 'deployment.json')).name;
    const calls = w.cli.calls().length;
    const refused = await deploy(w);
    assert.equal(refused.code, 2, refused.out);
    assert.match(refused.out, new RegExp(`refusing to UPDATE deployment ${name}, which finished earlier without --update`));
    const preview = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.org' }, ['--dry-run']);
    assert.equal(preview.code, 0, preview.out);
    assert.match(preview.out, /A real run would UPDATE deployment dnsid-gse-[0-9a-f]{8}, which finished earlier/);
    assert.match(preview.out, /changes trusted governance: dnsid-sandbox\.io -> example\.org/);
    // Only what changes, and what stays, not the creation list.
    assert.match(preview.out, /Terraform changes only what differs[\s\S]*The address, the certificate and its key[\s\S]*an update after that is untried/);
    // Which resource the change reaches and what the apply should then report, so the two can be compared; what the
    // preview can't know is said, too.
    assert.match(preview.out, /The lines above change one resource, the verifier's Cloud Run service \(its settings: a new revision\): the\n {2}service stage should end "0 added, 1 changed, 0 destroyed"\./);
    assert.match(preview.out, /gcloud's own name and version on the two services, which the live tests leave there,\n {2}are ignored\. Anything else changed on the deployment's resources outside this script is put back, and this\n {2}preview can't list that: it makes no call to Google Cloud\./);
    // With the same trust and settings nothing reaches the verifier.
    const same = await deploy(w, {}, ['--dry-run']);
    assert.equal(same.code, 0, same.out);
    assert.doesNotMatch(same.out, / {2}changes /);
    assert.match(same.out, /The trust and the settings stay as they are: the service stage should end "0 added, 0 changed, 0 destroyed"\./);
    assert.doesNotMatch(preview.out, /forwarding rule on 443/);
    assert.match(preview.out, /a real run needs --update for this/);
    assert.equal(w.cli.calls().length, calls, 'neither the refusal nor the preview called anything');
    const updated = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.org' }, ['--update']);
    assert.equal(updated.code, 0, updated.out);
    assert.match(updated.out, new RegExp(`Updating deployment ${name}`));
    assert.equal(json(join(w.stateDir, 'service/terraform.tfvars.json')).trusted_governance, 'example.org');
  });

  test('an update reads back what the state names before it applies anything: all this deployment\'s, it goes ahead; anything else, it is refused and changes nothing', async (t) => {
    const w = await world(t);
    assert.equal((await deploy(w)).code, 0);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    let calls = w.cli.calls().length;
    const updated = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.org' }, ['--update']);
    assert.equal(updated.code, 0, updated.out);
    assert.ok(updated.out.includes(`google_compute_global_address.edge: ok (${name}-ip, labeled dnsid-deployment=${name})`), updated.out);
    const order = w.cli.calls().slice(calls).map((c) => (c.tool === 'terraform' ? `tf:${c.args[0]}` : `${c.tool}:${c.args.includes('describe') && c.args[0] !== 'builds' ? 'describe' : ''}`));
    assert.equal(order.filter((c) => c === 'gcloud:describe').length, 18, 'every resource in the project, read back');
    assert.ok(order.lastIndexOf('gcloud:describe') < order.indexOf('tf:apply'), 'read back before anything is applied');

    // The state's name for the address is someone else's: refused before any apply, the record and DEPLOY_OUT as they were.
    w.cli.write('tfvalues.json', JSON.stringify({ 'google_compute_global_address.edge': { name: 'customer-ip' } }));
    const record = readFileSync(join(w.stateDir, 'deployment.json'));
    const out = readFileSync(w.deployOut);
    calls = w.cli.calls().length;
    const refused = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.com' }, ['--update']);
    assert.equal(refused.code, 1, refused.out);
    assert.match(refused.out, /google_compute_global_address\.edge: NOT THIS DEPLOYMENT'S: its name in the state is customer-ip/);
    assert.match(refused.out, /nothing was applied or changed, and the record is as it was/);
    assert.equal(terraform(w.cli.calls().slice(calls)).some((c) => c.args[0] === 'apply'), false, 'nothing applied');
    assert.deepEqual(readFileSync(join(w.stateDir, 'deployment.json')), record);
    assert.deepEqual(readFileSync(w.deployOut), out);
  });

  test("another copy of the recipe can't resume, update or tear down this copy's deployment; one whose copy is gone needs --update", async (t) => {
    const w = await world(t, { FAKE_SUBMIT_FAIL: '1' });
    const file = join(w.stateDir, 'deployment.json');
    const madeFrom = (recipe: string) => writeFileSync(file, JSON.stringify({ ...json(file), recipe }));
    assert.equal((await deploy(w)).code, 1);
    assert.equal(json(file).recipe, realpathSync(ROOT).replace(/\/$/, ''));
    const other = mkdtempSync(join(w.home, 'other-copy-'));
    for (const finished of [false, true]) {
      madeFrom(other);
      const calls = w.cli.calls().length;
      for (const [script, args] of [[DEPLOY, []], [DEPLOY, ['--update']], [DEPLOY, ['--dry-run']], [TEARDOWN, ['--yes']]] as const) {
        const r = await run(script, { ...w.env, FAKE_SUBMIT_FAIL: '' }, { args: [...args] });
        assert.equal(r.code, 2, `${finished} ${script} ${args.join(' ')}: ${r.out}`);
        assert.match(r.out, new RegExp(`holds deployment dnsid-gse-[0-9a-f]{8}, made from the recipe copy at ${other}, not this one`));
      }
      assert.equal(w.cli.calls().length, calls, 'nothing was called');
      madeFrom(join(w.home, 'gone'));
      const refused = await deploy(w, { FAKE_SUBMIT_FAIL: '' });
      assert.equal(refused.code, 2, refused.out);
      assert.match(refused.out, /would change recipe copy: .*gone \(no longer there\) -> /);
      const taken = await deploy(w, { FAKE_SUBMIT_FAIL: '' }, ['--update']);
      assert.equal(taken.code, 0, taken.out);
      assert.equal(json(file).recipe, realpathSync(ROOT).replace(/\/$/, ''));
      assert.equal(json(file).phase, 'ready');
    }
  });

  test('a rerun keeps the governance chosen at creation: unset is not the sandbox again, and a different value needs --update', async (t) => {
    const w = await world(t, { FAKE_SUBMIT_FAIL: '1', DNSID_TRUSTED_GOVERNANCE: 'example.org' });
    assert.equal((await deploy(w)).code, 1);
    const changed = await deploy(w, { FAKE_SUBMIT_FAIL: '', DNSID_TRUSTED_GOVERNANCE: 'dnsid-sandbox.io' });
    assert.equal(changed.code, 2, changed.out);
    assert.match(changed.out, /would change trusted governance: example\.org -> dnsid-sandbox\.io/);
    const env: Record<string, string> = { ...w.env, FAKE_SUBMIT_FAIL: '' };
    delete env['DNSID_TRUSTED_GOVERNANCE'];
    const resumed = await run(DEPLOY, env);
    assert.equal(resumed.code, 0, resumed.out);
    assert.match(resumed.out, /Resuming deployment/);
    assert.doesNotMatch(resumed.out, /TRUST: DNSID_TRUSTED_GOVERNANCE is not set/);
    assert.equal(json(join(w.stateDir, 'service/terraform.tfvars.json')).trusted_governance, 'example.org');
  });

  test('--settings: validated before anything runs, passed to the service stage, recorded, and kept on a rerun', async (t) => {
    const w = await world(t, { DNSID_TRUSTED_GOVERNANCE: 'example.org' });
    const file = (name: string, value: unknown) => {
      const path = join(w.home, name);
      writeFileSync(path, JSON.stringify(value));
      return path;
    };
    for (const bad of [{ signatureClockSkewSeconds: 60 }, { entityKeyPins: { 'dnsid-sandbox.io': [PIN] } }, { unknown: 1 }]) {
      const r = await deploy(w, {}, ['--settings', file('bad.json', bad)]);
      assert.equal(r.code, 2, r.out);
      assert.match(r.out, /the settings are refused: /);
    }
    assert.equal((await deploy(w, {}, ['--settings', join(w.home, 'missing.json')])).code, 2);
    assert.deepEqual(w.cli.calls(), []);
    const good = file('settings.json', { entityKeyPins: { 'example.org': [PIN] }, dnssecMode: 'validated', signatureClockSkewSeconds: 2, evidenceMaxAgeSeconds: 120 });
    // DNSSEC validated or required refuses every request with the SDK's resolver: said plainly, and confirmed explicitly.
    const preview = await deploy(w, {}, ['--dry-run', '--settings', good]);
    assert.equal(preview.code, 0, preview.out);
    assert.match(preview.out, /DNSSEC: DNSID_DNSSEC_MODE=validated REFUSES EVERY REQUEST with this recipe[\s\S]*\(a real run needs --confirm-dnssec for this\)/);
    const unconfirmedDnssec = await deploy(w, {}, ['--settings', good]);
    assert.equal(unconfirmedDnssec.code, 2, unconfirmedDnssec.out);
    assert.match(unconfirmedDnssec.out, /refusing to deploy DNSID_DNSSEC_MODE=validated, which refuses every request \(above\), without --confirm-dnssec; nothing was created/);
    assert.deepEqual(w.cli.calls(), []);
    const r = await deploy(w, {}, ['--settings', good, '--confirm-dnssec']);
    assert.equal(r.code, 0, r.out);
    const expected = { DNSID_DNSSEC_MODE: 'validated', DNSID_ENTITY_KEY_PINS: `example.org=${PIN}`, DNSID_SIGNATURE_CLOCK_SKEW_S: '2', DNSID_EVIDENCE_MAX_AGE_S: '120' };
    assert.deepEqual(json(join(w.stateDir, 'service/terraform.tfvars.json')).verifier_settings, expected);
    // The live governance case changes and restores the pins with the trust, and judges evidence age by the
    // deployment's own limit: DEPLOY_OUT carries both.
    assert.equal(json(w.deployOut).entity_key_pins, `example.org=${PIN}`);
    assert.equal(json(w.deployOut).evidence_max_age_s, 120);
    const again = await deploy(w, {}, ['--update', '--confirm-dnssec']);
    assert.equal(again.code, 0, again.out);
    assert.deepEqual(json(join(w.stateDir, 'service/terraform.tfvars.json')).verifier_settings, expected);

    // A partial file changes only what it gives, and says so for each setting before anything is applied.
    const partial = await deploy(w, {}, ['--update', '--confirm-dnssec', '--settings', file('partial.json', { signatureMaxAgeSeconds: 60 })]);
    assert.equal(partial.code, 0, partial.out);
    assert.match(partial.out, /kept DNSID_ENTITY_KEY_PINS: example\.org=/);
    assert.match(partial.out, /changed DNSID_SIGNATURE_MAX_AGE_S: the default -> 60[\s\S]*Login: /);
    assert.deepEqual(json(join(w.stateDir, 'service/terraform.tfvars.json')).verifier_settings, { ...expected, DNSID_SIGNATURE_MAX_AGE_S: '60' });
    // Removing one takes an explicit null.
    const removed = await deploy(w, {}, ['--update', '--settings', file('remove.json', { dnssecMode: null })]);
    assert.equal(removed.code, 0, removed.out);
    assert.match(removed.out, /removed DNSID_DNSSEC_MODE \(was validated; now the default\)/);
    assert.equal(json(join(w.stateDir, 'service/terraform.tfvars.json')).verifier_settings.DNSID_DNSSEC_MODE, undefined);
    // A trust change that would leave the pins for an organization no longer trusted is refused before anything runs.
    const calls = w.cli.calls().length;
    const orphaned = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'other.example' }, ['--update']);
    assert.equal(orphaned.code, 2, orphaned.out);
    assert.match(orphaned.out, /the settings are refused: .*does not trust/);
    assert.equal(w.cli.calls().length, calls);
  });
});

describe('deploy.sh: a deployment from nothing (simulated)', () => {
  test('two stages with separate state at explicit backend paths, the build with its own identity and storage, then DEPLOY_OUT', async (t) => {
    const w = await world(t);
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    const calls = w.cli.calls();
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    assert.match(name, /^dnsid-gse-[0-9a-f]{8}$/);

    // Each stage is initialized with its own backend path under STATE_DIR, providers as locked, data outside the tree.
    for (const stage of ['bootstrap', 'service']) {
      const init = terraform(calls).find((c) => c.stage === stage && c.args[0] === 'init');
      assert.ok(init?.args.includes(`-backend-config=path=${w.stateDir}/${stage}/terraform.tfstate`), stage);
      assert.ok(init?.args.includes('-lockfile=readonly'));
      assert.equal(init?.env?.TF_DATA_DIR, `${w.stateDir}/${stage}/tfdata`);
    }
    assert.deepEqual(stateOf(w, 'bootstrap'), BOOTSTRAP_RESOURCES);
    assert.deepEqual(stateOf(w, 'service'), SERVICE_RESOURCES);
    assert.deepEqual(readdirSync(join(ROOT, 'infra/bootstrap')).sort(), ['.terraform.lock.hcl', 'main.tf', 'outputs.tf', 'tests', 'variables.tf', 'versions.tf']);

    // The order: bootstrap applied, then the build, then the service stage, then the inventory.
    const order = calls.map((c) => (c.tool === 'terraform' ? `tf:${c.stage}:${c.args[0]}` : `gcloud:${c.args.slice(0, 2).join(' ')}`));
    const at = (label: string) => order.indexOf(label);
    assert.ok(at('tf:bootstrap:apply') < at('gcloud:builds submit'));
    assert.ok(at('gcloud:builds submit') < at('tf:service:apply'));
    assert.ok(at('tf:service:apply') < at('gcloud:compute forwarding-rules'));

    // The build: the deployment's own identity, source bucket and log location, tagged images, the uploaded allowlist.
    const submit = gcloud(calls).find((c) => c.args[1] === 'submit') as Call;
    const bucket = `gs://${name}-build`;
    assert.ok(submit.args.includes(`--service-account=projects/sandbox-project-1/serviceAccounts/${name}-build@sandbox-project-1.iam.gserviceaccount.com`));
    assert.ok(submit.args.includes(`--gcs-source-staging-dir=${bucket}/source`));
    assert.ok(submit.args.includes(`--gcs-log-dir=${bucket}/logs`));
    assert.ok(submit.args.includes('--async'));
    const subs = (submit.args.find((a) => a.startsWith('--substitutions=')) as string).slice('--substitutions='.length);
    assert.match(subs, new RegExp(`^_VERIFIER_IMAGE=us-central1-docker\\.pkg\\.dev/sandbox-project-1/${name}/verifier:[0-9a-f]{12}-1,_ORIGIN_IMAGE=[^,]+/origin:[0-9a-f]{12}-1,_DEPLOYMENT=${name}$`));
    assert.match(readFileSync(join(w.stateDir, 'builds/builds.tsv'), 'utf8'), /^[0-9a-f-]{36}\t[0-9a-f]{64}\t/);
    assert.equal(existsSync(join(w.stateDir, 'builds/context')), false, 'the uploaded copy is removed afterwards');

    // DEPLOY_OUT: valid, private, written once the endpoint answered with the verifier's denial.
    const out = parseDeployOut(readFileSync(w.deployOut, 'utf8'));
    assert.equal(statSync(w.deployOut).mode & 0o777, 0o600);
    assert.equal(out.endpoint, `https://127.0.0.1:${w.ep.port}`);
    assert.equal(out.images.verifier, json(join(w.stateDir, 'service/terraform.tfvars.json')).verifier_image);
    assert.equal((out.inventory as { source: string }).source, 'deploy.sh');
    assert.equal(out.state_dir, w.stateDir, 'the live tests lock it');
    assert.ok(w.ep.requests >= 1);
    for (const key of ['total_s', 'bootstrap_s', 'images_s', 'service_s', 'inventory_s', 'ready_s']) assert.equal(typeof out.timing[key], 'number', key);
    assert.equal(json(join(w.stateDir, 'deployment.json')).phase, 'ready');
    assert.match(r.out, /Deployed dnsid-gse-[0-9a-f]{8} in \d+s/);
    // No agent was given: the refusals are checked, and the run says it sent no signed request.
    assert.match(r.out, /ok: unsigned GET \/accounts: refused by the verifier \(signature_missing\)\n.*ok: unsigned GET \/dnsid-readiness-no-route, a path with no route[^\n]*\n.*ok: unsigned GET \/accounts with Host unserved-host\.invalid/);
    assert.match(r.out, /Status: {5}deployed, not verified with a signed request/);
    assert.equal(locked(join(w.stateDir, '.lock')), false);
  });

  test('state, records and certificate material are private', async (t) => {
    const w = await world(t);
    assert.equal((await deploy(w)).code, 0);
    for (const path of ['deployment.json', 'bootstrap/terraform.tfvars.json', 'service/certificate.pem', 'builds/images.json']) {
      assert.equal(statSync(join(w.stateDir, path)).mode & 0o077, 0, path);
    }
    for (const dir of ['', 'bootstrap', 'service', 'builds']) assert.equal(statSync(join(w.stateDir, dir)).mode & 0o777, 0o700, dir);
  });

  test('not advertised before the endpoint answers: a load balancer error until the bounded wait runs out is a failure, and DEPLOY_OUT unconfirmed', async (t) => {
    const w = await world(t);
    w.ep.mode = 'failing';
    const r = await deploy(w);
    assert.equal(r.code, 1);
    assert.match(r.out, /did not answer unsigned requests with the verifier's denial steadily for 180s within 1800s \(last: HTTP 500/);
    assert.match(r.out, /DEPLOY FAILED during: readiness/);
    unconfirmed(w);
    assert.ok(w.ep.requests > 1);
  });

  test('ready only after the denial held on every probe for 180 s, in bursts of 8 on new connections: the first denials are not enough', async (t) => {
    const w = await world(t);
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    // A burst of 8 every 5 s from the first denials until 180 s have passed: 37 rounds, 296 denials in a row, each its own
    // request; then the deployment's own 3 unsigned answers (no agent given).
    assert.equal(w.ep.requests, 296 + 3);
    assert.match(r.out, /first denials \(\d+s\): HTTP 403 cache-control="no-store" body="signature_missing" \(8\/8 verifier denials\); now every probe for 180s must be one/);
    assert.match(r.out, /Ready: HTTP 403 cache-control="no-store" body="signature_missing" \(8\/8 verifier denials\) \(296 denials in a row over 180s; Demo Bank answered 0 earlier probe round\(s\)\)/);
    assert.ok(Number(parseDeployOut(readFileSync(w.deployOut, 'utf8')).timing['ready_s']) >= 180);
  });

  test("a load balancer still settling (the live deployment of 2026-11-14: a 403, then 500s among 403s) isn't ready until it holds; each failure starts the window again", async (t) => {
    const w = await world(t);
    // The first round is all denials, request 10 (round 2) and request 50 (round 7) get the load balancer's 500, then it holds.
    w.ep.failsAt = (n) => n === 10 || n === 50;
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /not steady yet \(\d+s\): after 8 denial\(s\) in a row: HTTP 500 .*\(7\/8 verifier denials\)/);
    assert.match(r.out, /not steady yet \(\d+s\): after 32 denial\(s\) in a row: HTTP 500/);
    // 7 rounds until the last failure, then 37 rounds of denials.
    assert.equal(w.ep.requests, 7 * 8 + 296 + 3);
    assert.match(r.out, /\(296 denials in a row over 180s; Demo Bank answered 0 earlier probe round\(s\)\)/);
  });

  test("Demo Bank answering an unsigned probe (the eighth live deployment, 2026-11-14: the policy not yet in force on some front end) isn't ready: the policy must then hold for 600 s", async (t) => {
    const w = await world(t);
    // Round 1 is all denials; one probe of round 2 reaches Demo Bank; then every probe is the verifier's denial.
    w.ep.bypassAt = (n) => n === 12;
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    assert.match(
      r.out,
      /the authorization policy is not in force yet \(\d+s\): Demo Bank answered an unsigned request: HTTP 403 cache-control="no-store" body="\{\\"error\\":\\"identity_context_required\\"\}" \(7\/8 verifier denials, 1 answered by Demo Bank\); once it holds, every probe for 600s must be the verifier's denial/,
    );
    // 2 rounds until the bypass, then 121 rounds (600 s, every 5 s) of denials, not the usual 37.
    assert.equal(w.ep.requests, 2 * 8 + 121 * 8 + 3);
    assert.match(r.out, /\(968 denials in a row over 600s; Demo Bank answered 1 earlier probe round\(s\)\)/);
    assert.ok(Number(parseDeployOut(readFileSync(w.deployOut, 'utf8')).timing['ready_s']) >= 600);
  });

  test('Demo Bank answering now and then never lets readiness pass: a failure at the bounded wait, and DEPLOY_OUT unconfirmed', async (t) => {
    const w = await world(t);
    // One probe in every 100 rounds reaches Demo Bank: the 600 s hold never completes.
    w.ep.bypassAt = (n) => n % 800 === 5;
    const r = await deploy(w);
    assert.equal(r.code, 1);
    assert.match(r.out, /did not answer unsigned requests with the verifier's denial steadily for 600s within 1800s/);
    unconfirmed(w);
  });

  test('an endpoint that never holds the denial for 180 s is a failure at the bounded wait, and DEPLOY_OUT unconfirmed', async (t) => {
    const w = await world(t);
    w.ep.failsAt = (n) => n % 160 === 0;
    const r = await deploy(w);
    assert.equal(r.code, 1);
    assert.match(r.out, /did not answer unsigned requests with the verifier's denial steadily for 180s within 1800s/);
    unconfirmed(w);
  });

  test('an update whose readiness wait fails: DEPLOY_OUT says what is now deployed, unconfirmed; a rerun resumes and confirms it', async (t) => {
    const w = await world(t);
    assert.equal((await deploy(w)).code, 0);
    w.ep.mode = 'failing';
    const failed = await deploy(w, { DNSID_TRUSTED_GOVERNANCE: 'example.org' }, ['--update']);
    assert.equal(failed.code, 1, failed.out);
    assert.match(failed.out, /Removed \S+deploy\.json \(it described the deployment before this step\)/);
    assert.equal(json(w.deployOut).trusted_governance, 'example.org');
    unconfirmed(w);
    w.ep.mode = 'ready';
    const resumed = await deploy(w);
    assert.equal(resumed.code, 0, resumed.out);
    assert.match(resumed.out, /Resuming deployment dnsid-gse-[0-9a-f]{8}/);
    assert.equal(readDeployOut(w.deployOut).trusted_governance, 'example.org');
    assert.equal(json(join(w.stateDir, 'deployment.json')).phase, 'ready');
  });

  /** An agent's key file, as the portal exports it (a private JWK). */
  const agentKey = (w: World) => {
    const file = join(w.home, 'agent.jwk');
    writeFileSync(file, JSON.stringify(generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' })), { mode: 0o600 });
    return file;
  };

  test("with an agent and its key, the deploy ends with that agent's signed request served by Demo Bank as it, and the key goes nowhere", async (t) => {
    const w = await world(t);
    const file = agentKey(w);
    w.ep.agent = 'partner-agent.example';
    const r = await deploy(w, { DNSID_AGENT_ID: 'partner-agent.example', DNSID_AGENT_KEY_FILE: file });
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /ok: GET \/accounts signed by partner-agent\.example: served by Demo Bank, as partner-agent\.example/);
    assert.match(r.out, /ok: GET \/dnsid-readiness-no-route signed by partner-agent\.example: refused by Demo Bank \(not_found\)/);
    assert.match(r.out, /ok: GET \/accounts signed by partner-agent\.example for unserved-host\.invalid and sent with that Host: refused by the verifier \(authority_not_served\)/);
    assert.match(r.out, /Verified: {3}a request signed by partner-agent\.example was served by Demo Bank as that agent/);
    const key = String(json(file).d);
    const written = readdirSync(w.stateDir, { recursive: true }).map(String).filter((f) => statSync(join(w.stateDir, f)).isFile());
    for (const f of [...written.map((f) => join(w.stateDir, f)), w.deployOut]) assert.equal(readFileSync(f, 'utf8').includes(key), false, f);
    assert.equal(r.out.includes(key), false);
  });

  test('a genuine answer only: Demo Bank serving the signed request as another agent, or answering a path with no route unsigned, fails the run', async (t) => {
    const w = await world(t);
    const file = agentKey(w);
    w.ep.agent = 'someone-else.example';
    const r = await deploy(w, { DNSID_AGENT_ID: 'partner-agent.example', DNSID_AGENT_KEY_FILE: file });
    assert.equal(r.code, 1, r.out);
    assert.match(r.out, /NOT AS EXPECTED: GET \/accounts signed by partner-agent\.example: served by Demo Bank, as partner-agent\.example; got HTTP 200/);
    assert.match(r.out, /the deployment did not answer as expected/);
    unconfirmed(w);
    const uncovered = await world(t);
    uncovered.ep.coveredPath = '/accounts';
    const u = await deploy(uncovered);
    assert.equal(u.code, 1, u.out);
    assert.match(u.out, /NOT AS EXPECTED: unsigned GET \/dnsid-readiness-no-route, a path with no route: refused by the verifier \(signature_missing\); got HTTP 404/);
    unconfirmed(uncovered);
  });

  test('an agent without its key, or a key that is not one, is refused before anything is created', async (t) => {
    const w = await world(t);
    for (const [env, pattern] of [
      [{ DNSID_AGENT_ID: 'partner-agent.example' }, /DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE go together/],
      [{ DNSID_AGENT_ID: 'partner-agent.example', DNSID_AGENT_KEY_FILE: join(w.home, 'missing.jwk') }, /DNSID_AGENT_KEY_FILE cannot be read/],
    ] as const) {
      const r = await deploy(w, env);
      assert.equal(r.code, 2, r.out);
      assert.match(r.out, pattern);
    }
    assert.equal(w.cli.calls().length, 0, 'nothing was called');
    assert.equal(existsSync(w.stateDir), false, 'nothing was created');
  });

  test("an endpoint presenting another certificate never counts as ready (the deployment's own certificate is pinned)", async (t) => {
    const w = await world(t);
    const { service } = stageOutputs(selfSignedCertificate('127.0.0.1').cert, `https://127.0.0.1:${w.ep.port}`);
    w.cli.write('outputs-service.json', JSON.stringify(service));
    const r = await deploy(w);
    assert.equal(r.code, 1);
    assert.match(r.out, /last: connection: /);
    unconfirmed(w);
    assert.equal(w.ep.requests, 0, 'nothing was sent over the unverified connection');
  });
});

describe('deploy.sh and teardown.sh: authentication, without a key file or a second login', () => {
  const noTokens = (env: Record<string, string>) => {
    const copy = { ...env };
    delete copy['GOOGLE_OAUTH_ACCESS_TOKEN'];
    delete copy['CLOUDSDK_AUTH_ACCESS_TOKEN_FILE'];
    return copy;
  };
  const neverExposed = (w: World, r: Ran, token: string) => {
    assert.equal(r.out.includes(token), false, 'the token was printed');
    for (const call of w.cli.calls()) assert.equal(call.args.join(' ').includes(token), false, `the token was in arguments: ${call.args.join(' ')}`);
  };

  test('Application Default Credentials: Terraform reads them itself; gcloud gets a token minted from them, in a private file', async (t) => {
    const w = await world(t, { FAKE_ADC_TOKEN: 'adc-minted-token-0123456789' });
    const r = await run(DEPLOY, noTokens(w.env));
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Login: Application Default Credentials/);
    for (const call of terraform(w.cli.calls())) assert.equal(call.env?.GOOGLE_OAUTH_ACCESS_TOKEN, null);
    const g = gcloud(w.cli.calls()).filter((c) => c.args[0] !== 'auth');
    assert.ok(g.length > 0);
    for (const call of g) {
      assert.equal(call.token, 'adc-minted-token-0123456789\n');
      assert.equal(call.tokenMode, '600');
    }
    neverExposed(w, r, 'adc-minted-token-0123456789');
    // The private directory holding the token is gone afterwards.
    assert.equal(existsSync(g[0]?.tokenFile as string), false);
  });

  test('a short-lived token in GOOGLE_OAUTH_ACCESS_TOKEN: Terraform uses it; gcloud gets it in a private file', async (t) => {
    const w = await world(t);
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Login: a short-lived access token/);
    for (const call of terraform(w.cli.calls())) assert.equal(call.env?.GOOGLE_OAUTH_ACCESS_TOKEN, TOKEN);
    for (const call of gcloud(w.cli.calls())) {
      assert.equal(call.token, TOKEN);
      assert.equal(call.tokenMode, '600');
    }
    assert.equal(gcloud(w.cli.calls()).some((c) => c.args[0] === 'auth'), false, 'no other login is attempted');
    neverExposed(w, r, TOKEN);
  });

  test('a token file in CLOUDSDK_AUTH_ACCESS_TOKEN_FILE: gcloud reads it; Terraform gets its content', async (t) => {
    const w = await world(t);
    const file = join(w.home, 'token');
    writeFileSync(file, 'file-token-0123456789\n', { mode: 0o600 });
    const r = await run(DEPLOY, { ...noTokens(w.env), CLOUDSDK_AUTH_ACCESS_TOKEN_FILE: file });
    assert.equal(r.code, 0, r.out);
    for (const call of terraform(w.cli.calls())) assert.equal(call.env?.GOOGLE_OAUTH_ACCESS_TOKEN, 'file-token-0123456789');
    for (const call of gcloud(w.cli.calls())) assert.equal(call.tokenFile, file);
    neverExposed(w, r, 'file-token-0123456789');
  });

  test('no login at all: a clear instruction, exit 2, nothing created', async (t) => {
    const w = await world(t);
    const r = await run(DEPLOY, noTokens(w.env));
    assert.equal(r.code, 2);
    assert.match(r.out, /no Google Cloud login: run `gcloud auth application-default login`/);
    assert.equal(terraform(w.cli.calls()).length, 0);
  });

  test('an unreadable or empty token file is refused', async (t) => {
    const w = await world(t);
    const empty = join(w.home, 'empty');
    writeFileSync(empty, '');
    for (const file of [join(w.home, 'missing'), empty]) {
      const r = await run(DEPLOY, { ...noTokens(w.env), CLOUDSDK_AUTH_ACCESS_TOKEN_FILE: file });
      assert.equal(r.code, 2);
      assert.match(r.out, /CLOUDSDK_AUTH_ACCESS_TOKEN_FILE (names a file that can't be read|is empty)/);
    }
  });

  test('neither script refers to a key file, a credentials setting or a service-account login', () => {
    for (const file of ['scripts/deploy.sh', 'scripts/teardown.sh', 'scripts/test-live.sh', 'scripts/lib/common.sh', 'scripts/live/cloud.ts']) {
      const text = readFileSync(join(ROOT, file), 'utf8');
      assert.doesNotMatch(text, /activate-service-account|GOOGLE_APPLICATION_CREDENTIALS|key-file|credentials\s*=/, file);
    }
  });
});

describe('failures, recovery and teardown (simulated)', () => {
  const recordOf = (w: World) => json(join(w.stateDir, 'deployment.json'));

  test('failure after the bootstrap stage: the inventory is kept, a rerun resumes the same deployment, teardown removes everything', async (t) => {
    const w = await world(t, { FAKE_SUBMIT_FAIL: '1' });
    const failed = await deploy(w);
    assert.equal(failed.code, 1);
    assert.match(failed.out, /the image build could not be submitted/);
    assert.match(failed.out, /DEPLOY FAILED during: images[\s\S]*Retry \(resumes\): {2}scripts\/deploy\.sh {6}Remove it all: {2}scripts\/teardown\.sh/);
    assert.deepEqual(stateOf(w, 'bootstrap'), BOOTSTRAP_RESOURCES);
    assert.deepEqual(stateOf(w, 'service'), []);
    assert.equal(existsSync(w.deployOut), false);
    const name = recordOf(w).name;

    const resumed = await deploy({ ...w, env: { ...w.env, FAKE_SUBMIT_FAIL: '' } });
    assert.equal(resumed.code, 0, resumed.out);
    assert.match(resumed.out, new RegExp(`Resuming deployment ${name}`));
    assert.equal(recordOf(w).name, name);

    const down = await teardown(w);
    assert.equal(down.code, 0, down.out);
    assert.deepEqual(stateOf(w, 'service'), []);
    assert.equal(existsSync(join(w.stateDir, 'deployment.json')), false);
    const last = json(join(w.stateDir, 'last-teardown.json'));
    assert.equal(last.deployment, name);
    assert.equal(last.removed.length, BOOTSTRAP_REMOVED.length + SERVICE_RESOURCES.length);
    // Service before bootstrap.
    const destroys = terraform(w.cli.calls()).filter((c) => c.args[0] === 'destroy').map((c) => c.stage);
    assert.deepEqual(destroys, ['service', 'bootstrap']);
  });

  test('a failed image build: its log is shown, nothing is published, and teardown removes the bootstrap stage', async (t) => {
    const w = await world(t, { FAKE_BUILD_STATUSES: 'WORKING,FAILURE' });
    const failed = await deploy(w);
    assert.equal(failed.code, 1);
    assert.match(failed.out, /build [0-9a-f-]{36}: FAILURE/);
    assert.match(failed.out, /fake build log: step validate failed/);
    assert.equal(existsSync(join(w.stateDir, 'builds/images.json')), false);
    assert.deepEqual(stateOf(w, 'service'), []);
    const down = await teardown(w);
    assert.equal(down.code, 0, down.out);
    assert.deepEqual(stateOf(w, 'bootstrap'), []);
  });

  test('a build that never finishes is cancelled at the bounded wait', async (t) => {
    const w = await world(t, { FAKE_BUILD_STATUSES: 'WORKING' });
    const failed = await deploy(w);
    assert.equal(failed.code, 1);
    assert.match(failed.out, /still WORKING after 2700s; cancelling it/);
    assert.ok(gcloud(w.cli.calls()).some((c) => c.args[1] === 'cancel'));
  });

  test('a rerun after an interrupted wait waits for the same build instead of submitting another', async (t) => {
    const w = await world(t, { FAKE_BUILD_STATUSES: 'WORKING' });
    const ledger = join(w.stateDir, 'builds/builds.tsv');
    const interrupted = await run(DEPLOY, w.env, { killWhen: () => existsSync(ledger) && readFileSync(ledger, 'utf8').length > 0 });
    assert.equal(interrupted.code, 143, interrupted.out);
    assert.match(interrupted.out, /DEPLOY FAILED during: images \(exit 143\)/);
    assert.equal(locked(join(w.stateDir, '.lock')), false, 'the lock is released');
    const [id] = w.cli.read('submitted').trim().split('\n');
    // The build then finishes on its own.
    const build = JSON.parse(w.cli.read(`builds/${id}`));
    build.statuses = ['SUCCESS'];
    w.cli.write(`builds/${id}`, JSON.stringify(build));
    const resumed = await deploy(w);
    assert.equal(resumed.code, 0, resumed.out);
    assert.match(resumed.out, new RegExp(`Waiting for build ${id}, started earlier for this source`));
    assert.equal(w.cli.read('submitted').trim().split('\n').length, 1);
  });

  test('interrupted between submitting the build and recording it: teardown still finds the build by its tag and stops it', async (t) => {
    const w = await world(t, { FAKE_BUILD_STATUSES: 'WORKING' });
    // The fake records the submission before the script can record the id; killing then leaves the ledger without it.
    const interrupted = await run(DEPLOY, w.env, { killWhen: () => w.cli.exists('submitted') });
    assert.equal(interrupted.code, 143, interrupted.out);
    const [id] = w.cli.read('submitted').trim().split('\n');
    const r = await teardown(w);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, new RegExp(`build ${id}: CANCELLED`));
    assert.ok(gcloud(w.cli.calls()).some((c) => c.args[1] === 'cancel' && c.args[2] === id));
  });

  test('a build that succeeded before an interruption is reused, not rebuilt', async (t) => {
    const w = await world(t);
    assert.equal((await deploy(w)).code, 0);
    const again = await deploy(w, {}, ['--update']);
    assert.equal(again.code, 0, again.out);
    assert.match(again.out, /already built and published: reusing them/);
    assert.equal(w.cli.read('submitted').trim().split('\n').length, 1);
  });

  test('a failure partway through the service stage: what it created is in its state, and teardown removes it all', async (t) => {
    const w = await world(t, { FAKE_TF_FAIL_APPLY_SERVICE: '2', FAKE_TF_PARTIAL_SERVICE: SERVICE_RESOURCES.slice(0, 2).join(',') });
    const failed = await deploy(w);
    assert.equal(failed.code, 1);
    assert.match(failed.out, /terraform apply \(service\) failed; retrying once in 30 s/);
    assert.match(failed.out, /DEPLOY FAILED during: service/);
    assert.deepEqual(stateOf(w, 'service'), SERVICE_RESOURCES.slice(0, 2));
    assert.equal(existsSync(w.deployOut), false);
    const down = await teardown(w);
    assert.equal(down.code, 0, down.out);
    assert.match(down.out, /service stage: removing 2 resource\(s\)/);
    assert.deepEqual(stateOf(w, 'service'), []);
    assert.deepEqual(stateOf(w, 'bootstrap'), []);
  });

  // The tail of a real bootstrap failure (2026-11-14): the login could enable none of the APIs that weren't on already,
  // and Network Security wasn't. Identifiers removed; the first line is the provider's error heading.
  const ENABLE_REFUSED = [
    'Error: Error when reading or editing Project Service sandbox-project-1/networksecurity.googleapis.com: googleapi: Error 403: Permission denied to enable service [networksecurity.googleapis.com]',
    'Details:',
    '[',
    '  {',
    '    "@type": "type.googleapis.com/google.rpc.ErrorInfo",',
    '    "domain": "serviceusage.googleapis.com",',
    '    "metadata": {',
    '      "permission": "serviceusage.services.enable",',
    '      "service": "serviceusage.googleapis.com"',
    '    },',
    '    "reason": "AUTH_PERMISSION_DENIED"',
    '  }',
    ']',
    ', forbidden',
    '',
    '  with google_project_service.required["networksecurity.googleapis.com"],',
    '  on main.tf line 31, in resource "google_project_service" "required":',
    '  31: resource "google_project_service" "required" {',
    '',
  ].join('\n');

  test('an API the login may not enable: not retried, the API and the command that enables it are named, a rerun resumes', async (t) => {
    const w = await world(t, { FAKE_TF_FAIL_APPLY_BOOTSTRAP: '1' });
    w.cli.write('enable-refused.log', ENABLE_REFUSED);
    const env = { FAKE_TF_FAIL_LOG_BOOTSTRAP: join(w.cli.dir, 'enable-refused.log') };
    const failed = await deploy(w, env);
    assert.equal(failed.code, 1, failed.out);
    assert.equal(terraform(w.cli.calls()).filter((c) => c.stage === 'bootstrap' && c.args[0] === 'apply').length, 1);
    assert.doesNotMatch(failed.out, /retrying once/);
    assert.match(failed.out, /The login may not enable these APIs in project sandbox-project-1 \(permission serviceusage\.services\.enable\):\n  networksecurity\.googleapis\.com\n/);
    assert.match(failed.out, /\n  gcloud services enable networksecurity\.googleapis\.com --project=sandbox-project-1\n/);
    assert.match(failed.out, /DEPLOY FAILED during: bootstrap/);
    assert.equal(gcloud(w.cli.calls()).some((c) => c.args[0] === 'builds'), false, 'nothing after the bootstrap stage runs');
    assert.equal(existsSync(w.deployOut), false);
    // Once someone enables it, the same command resumes the same deployment.
    const name = json(join(w.stateDir, 'deployment.json')).name;
    const again = await deploy(w, env);
    assert.equal(again.code, 0, again.out);
    assert.equal(json(join(w.stateDir, 'deployment.json')).name, name);
  });

  test('a failure that mentions the permission but names no API it was refused is retried as before', async (t) => {
    const w = await world(t, { FAKE_TF_FAIL_APPLY_BOOTSTRAP: '1' });
    w.cli.write('other.log', 'Error: Error 403: caller lacks serviceusage.services.enable on another resource\n');
    const r = await deploy(w, { FAKE_TF_FAIL_LOG_BOOTSTRAP: join(w.cli.dir, 'other.log') });
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /terraform apply \(bootstrap\) failed; retrying once in 30 s/);
    assert.equal(terraform(w.cli.calls()).filter((c) => c.stage === 'bootstrap' && c.args[0] === 'apply').length, 2);
  });

  test('a STATE_DIR holding a deployment in another project or region is refused', async (t) => {
    const w = await world(t, { FAKE_SUBMIT_FAIL: '1' });
    await deploy(w);
    for (const env of [{ GOOGLE_CLOUD_PROJECT: 'other-project-2' }, { GOOGLE_CLOUD_REGION: 'europe-west4' }]) {
      const r = await deploy(w, env);
      assert.equal(r.code, 2);
      assert.match(r.out, /STATE_DIR already holds deployment dnsid-gse-[0-9a-f]{8} in another project or region/);
    }
    const r = await teardown(w, { GOOGLE_CLOUD_PROJECT: 'other-project-2' });
    assert.equal(r.code, 2);
    assert.match(r.out, /another project than GOOGLE_CLOUD_PROJECT; refusing/);
  });

  test('one command at a time per STATE_DIR: a live lock holder refuses the second, a stale lock is taken over', async (t) => {
    const w = await world(t);
    const lock = join(w.stateDir, '.lock');
    mkdirSync(w.stateDir, { recursive: true });
    symlinkSync(String(process.pid), lock);
    const busy = await deploy(w);
    assert.equal(busy.code, 3);
    assert.match(busy.out, /another deploy or teardown \(process \d+\) is using this STATE_DIR/);
    rmSync(lock);
    symlinkSync('999999', lock);
    const stale = await deploy(w);
    assert.equal(stale.code, 0, stale.out);
    assert.match(stale.out, /taking over a lock left by a process that is no longer running/);
    assert.equal(locked(lock), false);
    assert.equal(locked(`${lock}.break`), false);
  });

  test('a lock without its owner, or a stale lock another command is already taking over, is refused and left alone', async (t) => {
    const w = await world(t);
    const lock = join(w.stateDir, '.lock');
    // What the publication gap left (the lock made, its PID not yet written), and a lock naming no process.
    mkdirSync(lock, { recursive: true });
    const ownerless = await deploy(w);
    assert.equal(ownerless.code, 3, ownerless.out);
    rmSync(lock, { recursive: true });
    symlinkSync('not-a-pid', lock);
    assert.equal((await deploy(w)).code, 3);
    rmSync(lock);
    // A stale lock while a live contender holds .break: only that contender replaces it.
    symlinkSync('999999', lock);
    symlinkSync(String(process.pid), `${lock}.break`);
    const second = await deploy(w);
    assert.equal(second.code, 3, second.out);
    assert.match(second.out, /taking over this STATE_DIR's stale lock/);
    assert.equal(readlinkSync(lock), '999999');
    assert.deepEqual(w.cli.calls(), []);
  });

  test('contenders for a stale lock: exactly one takes it; a command releases only its own lock', async (t) => {
    const w = await world(t);
    const lock = join(w.stateDir, '.lock');
    mkdirSync(w.stateDir, { recursive: true });
    symlinkSync('999999', lock);
    const common = join(ROOT, 'scripts/lib/common.sh');
    const contend = `source '${common}'; dg_lock '${w.stateDir}'; echo TOOK; sleep 1; dg_unlock`;
    const ran = await Promise.all(Array.from({ length: 8 }, () => run('-c', { PATH: process.env['PATH'] ?? '' }, { args: [contend] })));
    assert.equal(ran.filter((r) => r.out.includes('TOOK')).length, 1, ran.map((r) => r.out).join('\n'));
    assert.deepEqual(ran.map((r) => r.code).sort(), [0, 3, 3, 3, 3, 3, 3, 3]);
    assert.equal(locked(lock), false);
    // Its lock replaced by another holder's, a command leaves that one in place.
    const own = await run('-c', { PATH: process.env['PATH'] ?? '' }, { args: [`source '${common}'; dg_lock '${w.stateDir}'; ln -sfn 1 '${lock}'; dg_unlock`] });
    assert.equal(own.code, 0, own.out);
    assert.equal(readlinkSync(lock), '1');
  });

  test("the plan is made again under the lock: a phase or a setting changed by another command meanwhile stops the run", async (t) => {
    const w = await world(t);
    assert.equal((await deploy(w)).code, 0);
    const record = join(w.stateDir, 'deployment.json');
    // TEST ONLY: mkdir, first called after the plan is read, lets another command change the record then (once).
    const hook = join(w.home, 'hook');
    mkdirSync(hook);
    writeFileSync(
      join(hook, 'mkdir'),
      `#!/bin/sh\nif [ -f "$FAKE_CHANGE" ]; then node -e 'const fs = require("node:fs"); const [r, c] = process.argv.slice(1); fs.writeFileSync(r, JSON.stringify({ ...JSON.parse(fs.readFileSync(r, "utf8")), ...JSON.parse(fs.readFileSync(c, "utf8")) })); fs.rmSync(c)' "${record}" "$FAKE_CHANGE"; fi\nPATH="\${PATH#*:}" exec mkdir "$@"\n`,
      { mode: 0o755 },
    );
    const change = join(w.home, 'change.json');
    const env = { PATH: `${hook}:${w.env['PATH']}`, FAKE_CHANGE: change };
    // An unfinished deployment (a resume needs no --update) that another command finishes meanwhile.
    writeFileSync(record, JSON.stringify({ ...json(record), phase: 'service' }));
    writeFileSync(change, JSON.stringify({ phase: 'ready' }));
    const calls = w.cli.calls().length;
    const resumed = await deploy(w, env);
    assert.equal(resumed.code, 1, resumed.out);
    assert.match(resumed.out, /deployment\.json changed while this command started/);
    // A tighter setting another update made meanwhile is kept, not overwritten with the settings planned before it.
    const tighter = JSON.stringify({ dnssecMode: 'validated' });
    writeFileSync(change, JSON.stringify({ settings: tighter }));
    const updated = await deploy(w, env, ['--update']);
    assert.equal(updated.code, 1, updated.out);
    assert.equal(json(record).settings, tighter);
    assert.equal(w.cli.calls().length, calls, 'nothing was called');
  });

  test('a relative STATE_DIR, DEPLOY_OUT and settings file are the same files for the scripts and for Terraform, which runs in the stage directory', async (t) => {
    const w = await world(t);
    const env = { ...w.env, STATE_DIR: 'relative-state', DEPLOY_OUT: 'out/relative.json' };
    writeFileSync(join(w.home, 'settings.json'), JSON.stringify({ signatureMaxAgeSeconds: 60 }));
    const made = await run(DEPLOY, env, { cwd: w.home, args: ['--settings', 'settings.json'] });
    assert.equal(made.code, 0, made.out);
    const state = join(realpathSync(w.home), 'relative-state');
    assert.equal(readDeployOut(join(w.home, 'out/relative.json')).project, 'sandbox-project-1');
    assert.equal(json(join(state, 'deployment.json')).deploy_out, join(realpathSync(w.home), 'out/relative.json'));
    assert.equal(json(join(state, 'service/terraform.tfvars.json')).verifier_settings.DNSID_SIGNATURE_MAX_AGE_S, '60');
    const init = terraform(w.cli.calls()).find((c) => c.args[0] === 'init');
    assert.ok(init?.args.includes(`-backend-config=path=${state}/bootstrap/terraform.tfstate`), JSON.stringify(init));
    assert.equal(init?.env?.TF_DATA_DIR, `${state}/bootstrap/tfdata`);
    assert.deepEqual(stateOf({ ...w, stateDir: state }, 'service'), SERVICE_RESOURCES);
    const removed = await run(TEARDOWN, env, { cwd: w.home, args: ['--yes'] });
    assert.equal(removed.code, 0, removed.out);
    assert.deepEqual(stateOf({ ...w, stateDir: state }, 'service'), []);
    assert.equal(existsSync(join(w.home, 'out/relative.json')), false);
  });
});

describe('teardown.sh (simulated)', () => {
  async function deployed(t: TestContext, extra: Record<string, string> = {}): Promise<World> {
    const w = await world(t, extra);
    const r = await deploy(w);
    assert.equal(r.code, 0, r.out);
    return w;
  }

  test("a complete deployment: service then bootstrap, a final inventory, what was removed, and the deployment's state goes; a second run finds nothing", async (t) => {
    const w = await deployed(t);
    // The live tests' reports, where they go by default: never the deployment's state.
    mkdirSync(join(w.stateDir, 'live-out'));
    writeFileSync(join(w.stateDir, 'live-out', 'report.json'), '{"cases":[]}');
    const r = await teardown(w);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Removed deployment dnsid-gse-[0-9a-f]{8}:\n {2}service: google_cloud_run_v2_service\.verifier/);
    assert.match(r.out, /Confirmed: nothing named dnsid-gse-[0-9a-f]{8} remains/);
    // The API enablements are in the bootstrap stage's state, and the APIs stay enabled: said as kept, never as removed.
    const removedList = r.out.slice(r.out.indexOf('Removed deployment'), r.out.indexOf('Confirmed:'));
    assert.doesNotMatch(removedList, /google_project_service/);
    for (const resource of BOOTSTRAP_REMOVED) assert.ok(removedList.includes(`  bootstrap: ${resource}\n`), resource);
    assert.match(r.out, /bootstrap stage: removing 7 resource\(s\), and dropping 1 API enablement\(s\) from its state \(the APIs stay enabled\)/);
    assert.match(r.out, /service stage: removing 17 resource\(s\)\n/);
    assert.match(r.out, /Kept on purpose: the enabled APIs\. These stay enabled in sandbox-project-1; only their entries in the state are gone:\n {2}compute\.googleapis\.com\n/);
    // What is removed from STATE_DIR, and what is left in it, as the output says.
    assert.ok(removedList.includes(`  its state in ${w.stateDir}: both stages' Terraform state and logs, the build records, the deployment record\n`), r.out);
    assert.ok(
      r.out.endsWith(
        `Left in ${w.stateDir}, yours to remove when you no longer need them:\n` +
          "  last-teardown.json: this teardown's record (the deployment's name, the project, what was found, removed and confirmed)\n" +
          "  live-out/: the live tests' reports (they name the agent, the endpoint address and the deployment)\n",
      ),
      r.out,
    );
    assert.deepEqual(readdirSync(w.stateDir).sort(), ['last-teardown.json', 'live-out']);
    assert.equal(existsSync(join(w.stateDir, 'live-out', 'report.json')), true);
    const last = json(join(w.stateDir, 'last-teardown.json'));
    assert.deepEqual(last.kept_enabled_apis, ['compute.googleapis.com']);
    assert.equal((last.removed as string[]).some((entry) => entry.includes('google_project_service')), false);
    for (const kind of ['compute-forwarding-rules', 'compute-addresses', 'run-services', 'artifacts-repositories', 'storage-buckets', 'iam-service-accounts', 'network-security-authz-policies', 'service-extensions-authz-extensions']) {
      assert.ok(gcloud(w.cli.calls()).some((c) => c.args.slice(0, c.args.indexOf('list')).join('-') === kind && c.args.some((a) => a.startsWith('--filter='))), kind);
    }
    for (const gone of ['deployment.json', 'bootstrap', 'service', 'builds', 'deploy-out.json']) assert.equal(existsSync(join(w.stateDir, gone)), false, gone);
    // DEPLOY_OUT where the deploy wrote it (here outside STATE_DIR), and said.
    assert.equal(existsSync(w.deployOut), false);
    assert.ok(r.out.includes(`  DEPLOY_OUT ${w.deployOut}\n`), r.out);
    const again = await teardown(w);
    assert.equal(again.code, 0);
    assert.match(again.out, /Nothing to tear down: no deployment state/);
  });

  test('--dry-run lists what would be removed and removes nothing; an unknown option is refused before anything runs', async (t) => {
    const w = await deployed(t);
    const id = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    w.cli.write(`builds/${id}`, JSON.stringify({ statuses: ['WORKING'], subs: {} }));
    w.cli.write('ongoing', `${id} ${json(join(w.stateDir, 'deployment.json')).name as string}\n`);
    const before = w.cli.calls().length;
    const r = await teardown(w, {}, ['--dry-run']);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Teardown preview for deployment dnsid-gse-[0-9a-f]{8}/);
    assert.match(r.out, /service stage state, would be removed:\n {2}google_cloud_run_v2_service\.verifier/);
    // The API enablements are listed apart: they would be dropped from the state, and the APIs stay enabled.
    assert.ok(r.out.includes(`bootstrap stage state, would be removed:\n  ${BOOTSTRAP_REMOVED.join('\n  ')}\nbootstrap stage state, would be dropped from the state only (the APIs stay enabled):\n  google_project_service.required["compute.googleapis.com"]\n`), r.out);
    assert.doesNotMatch(r.out, /service stage state, would be dropped/);
    assert.match(r.out, /Found in sandbox-project-1 before removal, listed by name:[\s\S]*running builds: aaaaaaaa/);
    assert.match(r.out, /DRY RUN: nothing cancelled or removed/);
    const calls = w.cli.calls().slice(before);
    assert.equal(terraform(calls).some((c) => c.args.includes('destroy')), false);
    assert.equal(gcloud(calls).some((c) => c.args.includes('cancel') || c.args.includes('delete')), false);
    for (const kept of ['deployment.json', 'bootstrap/terraform.tfstate', 'service/terraform.tfstate']) assert.equal(existsSync(join(w.stateDir, kept)), true, kept);

    const unknown = await teardown(w, {}, ['--dry-rn']);
    assert.equal(unknown.code, 2);
    assert.match(unknown.out, /usage: scripts\/teardown\.sh \[--dry-run \| --yes\] \[--record-account\]/);
    assert.equal(w.cli.calls().length, before + calls.length);
  });

  test("only the deployment's own state and builds are touched: no delete commands, other deployments' builds left alone", async (t) => {
    const w = await deployed(t);
    // Another deployment's build, still running, in the same project.
    w.cli.write('builds/11111111-2222-3333-4444-5555aaaa5555', JSON.stringify({ statuses: ['WORKING'], subs: {} }));
    w.cli.write('ongoing', '11111111-2222-3333-4444-5555aaaa5555 dnsid-gse-ffffffff\n');
    const r = await teardown(w);
    assert.equal(r.code, 0, r.out);
    const calls = gcloud(w.cli.calls());
    assert.equal(calls.some((c) => c.args.includes('delete')), false);
    assert.equal(calls.some((c) => c.args[1] === 'cancel' && c.args[2]?.startsWith('11111111')), false);
  });

  // Before anything is cancelled or removed, what the state names is read back from the project (and the account
  // compared): a refusal destroys nothing, cancels nothing, and keeps the state and DEPLOY_OUT.
  async function refused(t: TestContext, change: (w: World, name: string) => void, pattern: RegExp, env: Record<string, string> = {}, code = 1) {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    const id = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    w.cli.write(`builds/${id}`, JSON.stringify({ statuses: ['WORKING'], subs: { _DEPLOYMENT: name } }));
    w.cli.write('ongoing', `${id} ${name}\n`);
    change(w, name);
    const states = [stateOf(w, 'service'), stateOf(w, 'bootstrap')];
    const before = w.cli.calls().length;
    for (const args of [['--dry-run'], []]) {
      const r = await teardown(w, env, args);
      assert.equal(r.code, code, r.out);
      assert.match(r.out, pattern);
      if (args.length === 0 && code === 1) assert.match(r.out, /nothing was cancelled or removed, and the state is kept/);
    }
    const calls = w.cli.calls().slice(before);
    assert.equal(terraform(calls).some((c) => c.args[0] === 'destroy'), false, 'nothing destroyed');
    assert.equal(gcloud(calls).some((c) => c.args[1] === 'cancel'), false, 'no build cancelled');
    assert.deepEqual([stateOf(w, 'service'), stateOf(w, 'bootstrap')], states);
    for (const kept of [join(w.stateDir, 'deployment.json'), w.deployOut]) assert.equal(existsSync(kept), true, kept);
    return w;
  }

  test("a resource id in the state swapped for another resource's: refused, and the preview says a real run would refuse", async (t) => {
    const w = await refused(
      t,
      (w) => w.cli.write('tfvalues.json', JSON.stringify({ 'google_compute_global_address.edge': { id: 'projects/sandbox-project-1/global/addresses/customer-ip' } })),
      /google_compute_global_address\.edge: NOT THIS DEPLOYMENT'S: its id names customer-ip/,
    );
    assert.match((await teardown(w, {}, ['--dry-run'])).out, /A real run would refuse/);
  });

  test('a resource whose id is the deployment\'s but whose name in the state, which destroy acts on, is another\'s: refused', async (t) => {
    await refused(
      t,
      (w) => w.cli.write('tfvalues.json', JSON.stringify({ 'google_compute_global_address.edge': { name: 'customer-ip' } })),
      /google_compute_global_address\.edge: NOT THIS DEPLOYMENT'S: its name in the state is customer-ip, not dnsid-gse-[0-9a-f]{8}-ip \(destroy acts on it\)/,
    );
  });

  test('a resource in the state that is not one the deployment creates: refused', async (t) => {
    await refused(
      t,
      (w) => {
        writeFileSync(join(w.stateDir, 'bootstrap/terraform.tfstate'), `${BOOTSTRAP_RESOURCES.join('\n')}\ngoogle_sql_database_instance.customer\n`);
        w.cli.write('tfvalues.json', JSON.stringify({ 'google_sql_database_instance.customer': { id: 'customer-db' } }));
      },
      /google_sql_database_instance\.customer: NOT THIS DEPLOYMENT'S: google_sql_database_instance is not a kind of resource this deployment creates/,
    );
  });

  test("a resource in the project without the deployment's label: refused", async (t) => {
    await refused(
      t,
      (w, name) => w.cli.write('described.json', JSON.stringify({ [`${name}-https`]: { name: `${name}-https`, labels: { 'managed-by': 'terraform' } } })),
      /google_compute_global_forwarding_rule\.https: NOT THIS DEPLOYMENT'S: dnsid-gse-[0-9a-f]{8}-https does not carry the label dnsid-deployment=dnsid-gse-[0-9a-f]{8}/,
    );
  });

  test('the deploy records the signed-in account; another account, or none that can be read, is refused', async (t) => {
    const w = await refused(t, () => {}, /signed in as someone-else@example\.com, but deployment dnsid-gse-[0-9a-f]{8} was made by deployer@example\.com/, { FAKE_ACCOUNT: 'someone-else@example.com' }, 2);
    assert.equal(json(join(w.stateDir, 'deployment.json')).account, 'deployer@example.com');
    const unread = await teardown(w, { FAKE_ACCOUNT_FAIL: '1' });
    assert.equal(unread.code, 2, unread.out);
    assert.match(unread.out, /the signed-in account could not be read/);
    // A refused update changes nothing, the record included (its trust and phase too).
    const record = readFileSync(join(w.stateDir, 'deployment.json'));
    const calls = w.cli.calls().length;
    const update = await deploy(w, { FAKE_ACCOUNT: 'someone-else@example.com', DNSID_TRUSTED_GOVERNANCE: 'example.org' }, ['--update']);
    assert.equal(update.code, 2, update.out);
    assert.match(update.out, /Nothing was changed/);
    assert.deepEqual(readFileSync(join(w.stateDir, 'deployment.json')), record, 'deployment.json byte for byte as it was');
    assert.equal(terraform(w.cli.calls().slice(calls)).some((c) => c.args[0] === 'apply'), false, 'nothing applied');
    assert.equal(terraform(w.cli.calls()).some((c) => c.args[0] === 'destroy'), false);
  });

  test("a build in the deployment's records that is tagged for another deployment: refused, not cancelled", async (t) => {
    await refused(
      t,
      (w) => {
        const other = 'bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee';
        w.cli.write(`builds/${other}`, JSON.stringify({ statuses: ['WORKING'], subs: { _DEPLOYMENT: 'dnsid-gse-ffffffff' } }));
        writeFileSync(join(w.stateDir, 'builds/builds.tsv'), `${readFileSync(join(w.stateDir, 'builds/builds.tsv'), 'utf8')}${other}\tx\ty\tz\n`);
      },
      /build bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee: NOT THIS DEPLOYMENT'S: in this deployment's build records, but not tagged dnsid-gse-[0-9a-f]{8}/,
    );
  });

  test('a valid teardown reads every resource back before it removes anything; one already gone is no reason to stop', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    w.cli.write('described.json', JSON.stringify({ [`${name}-origin`]: null }));
    const before = w.cli.calls().length;
    const r = await teardown(w);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /google_cloud_run_v2_service\.origin: gone \(no longer in the project\)/);
    assert.ok(r.out.includes(`google_compute_global_address.edge: ok (${name}-ip, labeled dnsid-deployment=${name})`), r.out);
    assert.ok(r.out.includes(`google_service_account.build: ok (${name}-build)`), r.out);
    // Every resource in both states has its line: read back, kept, or (the grants) checked from the state.
    for (const address of [...SERVICE_RESOURCES, ...BOOTSTRAP_RESOURCES]) assert.match(r.out, new RegExp(`  ${address.replace(/[.[\]"]/g, '\\$&')}: (ok|gone|kept)`), address);
    const order = w.cli.calls().slice(before).map((c) => (c.tool === 'terraform' ? `tf:${c.args[0]}` : `${c.tool}:${c.args.includes('describe') && c.args[0] !== 'builds' ? 'describe' : ''}`));
    assert.ok(order.indexOf('curl:') < order.indexOf('gcloud:describe'));
    assert.ok(order.lastIndexOf('gcloud:describe') < order.indexOf('tf:destroy'));
    assert.equal(order.filter((c) => c === 'gcloud:describe').length, 18, 'every resource in the project, read once');
  });

  test("each resource's name and project in the state, which destroy acts on, must be the deployment's as well as its id: every kind is checked", async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    // Every resource in both states, one changed at a time, as `terraform show -json` gives them.
    const show = (stage: string) =>
      stateResources(JSON.parse(spawnSync('terraform', [`-chdir=${join(ROOT, 'infra', stage)}`, 'show', '-json'], { env: { ...w.env, TF_DATA_DIR: join(w.stateDir, stage, 'tfdata') }, encoding: 'utf8' }).stdout));
    const found = (args: string[]) => ({ found: { name: (args[3] as string).replace(/^gs:\/\//, ''), labels: { 'dnsid-deployment': name } } });
    let kinds = 0;
    for (const stage of ['service', 'bootstrap']) {
      const resources = show(stage);
      assert.equal(ownership(resources, name, 'sandbox-project-1', found).problems, 0, stage);
      for (const [i, r] of resources.entries()) {
        const changes = Object.entries({ name: 'customer-thing', project: 'customer-project', member: 'user:someone@example.com', bucket: 'b/customer-bucket', repository: 'customer-repository' }).filter(([k]) => k in r.values);
        if (r.type === 'google_project_service' || r.type.startsWith('tls_') || r.type === 'random_password') continue;
        assert.ok(changes.length > 0, r.address);
        kinds += 1;
        for (const [key, value] of changes) {
          const changed = resources.map((x, j) => (j === i ? { ...x, values: { ...x.values, [key]: value } } : x));
          const result = ownership(changed, name, 'sandbox-project-1', found);
          assert.ok(result.problems > 0 && result.lines.some((line) => line.startsWith(`${r.address}: NOT THIS DEPLOYMENT'S`)), `${r.address} ${key}: ${result.lines.join('\n')}`);
        }
      }
    }
    assert.equal(kinds, SERVICE_RESOURCES.length - 3 + BOOTSTRAP_RESOURCES.length - 1, 'every resource in the project, and every grant');
  });

  test('not run from a terminal, the teardown needs --yes (CI=true confirms it too); the preview needs none', async (t) => {
    const w = await deployed(t);
    const before = w.cli.calls().length;
    const unconfirmed = await run(TEARDOWN, w.env);
    assert.equal(unconfirmed.code, 2, unconfirmed.out);
    assert.match(unconfirmed.out, /not run from a terminal, so there is no one to confirm the teardown: rerun with --yes \(look first with --dry-run\)\. Nothing was changed/);
    assert.equal(w.cli.calls().length, before, 'nothing was called');
    assert.equal(existsSync(join(w.stateDir, 'deployment.json')), true);
    assert.equal((await run(TEARDOWN, w.env, { args: ['--dry-run', '--yes'] })).code, 2, 'one or the other');
    assert.equal((await run(TEARDOWN, w.env, { args: ['--dry-run'] })).code, 0);
    const ci = await run(TEARDOWN, { ...w.env, CI: 'true' });
    assert.equal(ci.code, 0, ci.out);
    assert.match(ci.out, /Removed deployment dnsid-gse-[0-9a-f]{8}:/);
  });

  test('from a terminal, the teardown asks once, after the checks: anything but yes removes nothing', async (t) => {
    // A terminal, through util-linux script(1) (where it isn't installed, as on macOS, this test is skipped).
    if (spawnSync('script', ['--version']).status !== 0) return t.skip('util-linux script(1) is not installed');
    const w = await deployed(t);
    const asked = (answer: string) =>
      new Promise<Ran>((resolve) => {
        const child = spawn('script', ['-qec', `bash '${TEARDOWN}'`, '/dev/null'], { cwd: tmpdir(), env: w.env, stdio: ['pipe', 'pipe', 'pipe'] });
        let out = '';
        const take = (chunk: Buffer) => {
          out += chunk.toString('utf8');
          if (out.includes('Type yes to go on: ') && !child.stdin.writableEnded) child.stdin.end(`${answer}\n`);
        };
        child.stdout.on('data', take);
        child.stderr.on('data', take);
        child.on('close', (code, signal) => resolve({ code, signal, out }));
      });
    const no = await asked('no');
    assert.equal(no.code, 2, no.out);
    assert.match(no.out, /What the state names, read back[\s\S]*Remove deployment dnsid-gse-[0-9a-f]{8} and everything in its state from sandbox-project-1\? Type yes to go on: [\s\S]*not confirmed: nothing was cancelled or removed/);
    assert.equal(terraform(w.cli.calls()).some((c) => c.args[0] === 'destroy'), false);
    const yes = await asked('yes');
    assert.equal(yes.code, 0, yes.out);
    assert.match(yes.out, /Removed deployment/);
  });

  test('a record that names no account (before 0.1.2): refused; --record-account records it only when every resource is the deployment\'s', async (t) => {
    const w = await deployed(t);
    const file = join(w.stateDir, 'deployment.json');
    const { account, ...older } = json(file);
    assert.equal(account, 'deployer@example.com');
    writeFileSync(file, JSON.stringify(older));
    const calls = w.cli.calls().length;
    const plain = await teardown(w);
    assert.equal(plain.code, 2, plain.out);
    assert.match(plain.out, /names no account it was made with \(a deployment made before version 0\.1\.2\)[\s\S]*preview with --dry-run --record-account/);
    assert.equal(terraform(w.cli.calls().slice(calls)).some((c) => c.args[0] === 'destroy'), false);
    // The preview says what it would do, and does nothing.
    const preview = await teardown(w, {}, ['--dry-run', '--record-account']);
    assert.equal(preview.code, 0, preview.out);
    assert.match(preview.out, /Signed in as deployer@example\.com: with --record-account, it is recorded as the deployment's account only if every resource below is this deployment's/);
    assert.match(preview.out, /A real run with --record-account would record deployer@example\.com as the deployment's account, then remove it/);
    assert.equal(json(file).account, undefined);
    // A state that names what isn't the deployment's: refused, nothing recorded or removed.
    w.cli.write('tfvalues.json', JSON.stringify({ 'google_compute_url_map.edge': { project: 'customer-project' } }));
    const mismatched = await teardown(w, {}, ['--record-account']);
    assert.equal(mismatched.code, 1, mismatched.out);
    assert.match(mismatched.out, /google_compute_url_map\.edge: NOT THIS DEPLOYMENT'S: its project in the state is customer-project/);
    assert.equal(json(file).account, undefined);
    assert.equal(terraform(w.cli.calls().slice(calls)).some((c) => c.args[0] === 'destroy'), false);
    // Matching state: the account is recorded, and the teardown goes on.
    w.cli.write('tfvalues.json', '{}');
    const adopted = await teardown(w, {}, ['--record-account']);
    assert.equal(adopted.code, 0, adopted.out);
    assert.match(adopted.out, /Recorded deployer@example\.com as the account deployment dnsid-gse-[0-9a-f]{8} was made with \(--record-account\)[\s\S]*Removed deployment/);
  });

  test("a deploy-out.json in STATE_DIR that names another deployment is not removed", async (t) => {
    const w = await deployed(t);
    const other = join(w.stateDir, 'deploy-out.json');
    writeFileSync(other, JSON.stringify({ ...json(w.deployOut), deployment: 'dnsid-gse-ffffffff' }));
    const r = await teardown(w);
    assert.equal(r.code, 0, r.out);
    assert.equal(json(other).deployment, 'dnsid-gse-ffffffff', 'kept');
    assert.equal(existsSync(w.deployOut), false, "the deployment's own DEPLOY_OUT is removed");
    assert.match(r.out, /Left in [^\n]*:\n[\s\S]* {2}deploy-out\.json\n/);
  });

  test('a build still running is cancelled and seen to stop before anything is removed', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    const id = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    w.cli.write(`builds/${id}`, JSON.stringify({ statuses: ['WORKING'], subs: { _DEPLOYMENT: name } }));
    w.cli.write('ongoing', `${id} ${name}\n`);
    const r = await teardown(w);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, new RegExp(`build ${id}: CANCELLED`));
    const order = w.cli.calls().map((c) => (c.tool === 'terraform' ? `tf:${c.args[0]}` : `g:${c.args[1]}`));
    assert.ok(order.indexOf('g:cancel') < order.indexOf('tf:destroy'));
  });

  test('a build that cannot be confirmed stopped: nothing is removed, the state is kept, exit 1', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    const id = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    w.cli.write(`builds/${id}`, JSON.stringify({ statuses: ['WORKING'], subs: { _DEPLOYMENT: name } }));
    w.cli.write('ongoing', `${id} ${name}\n`);
    // The cancel doesn't take: the fake keeps reporting WORKING.
    const sticky = w.cli.read('bin/gcloud').replace("build.statuses = ['CANCELLED'];", '');
    writeFileSync(join(w.cli.bin, 'gcloud'), sticky, { mode: 0o755 });
    const r = await teardown(w);
    assert.equal(r.code, 1);
    assert.match(r.out, new RegExp(`could not be confirmed stopped, so nothing was removed: ${id} \\(WORKING\\)`));
    assert.match(r.out, /TEARDOWN NOT COMPLETE/);
    assert.deepEqual(stateOf(w, 'service'), SERVICE_RESOURCES);
    assert.deepEqual(stateOf(w, 'bootstrap'), BOOTSTRAP_RESOURCES);
  });

  test("the project's builds can't be listed: nothing is removed, exit 1", async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_BUILDS_LIST_FAIL: '1' });
    assert.equal(r.code, 1);
    assert.match(r.out, /a running build can't be ruled out/);
    assert.deepEqual(stateOf(w, 'service'), SERVICE_RESOURCES);
  });

  test('a removal that fails twice keeps the state and says so; a retry later completes', async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_TF_FAIL_DESTROY_SERVICE: '2' });
    assert.equal(r.code, 1);
    assert.match(r.out, /terraform destroy \(service\) failed twice/);
    assert.match(r.out, /TEARDOWN NOT COMPLETE \(during: removing the service stage/);
    assert.deepEqual(stateOf(w, 'service'), SERVICE_RESOURCES);
    assert.deepEqual(stateOf(w, 'bootstrap'), BOOTSTRAP_RESOURCES, 'the bootstrap stage is not touched while the service stage remains');
    const retry = await teardown(w);
    assert.equal(retry.code, 0, retry.out);
  });

  test('a destroy that reports success but leaves resources in the state is not confirmed', async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_TF_DESTROY_KEEPS_SERVICE: '1' });
    assert.equal(r.code, 1);
    assert.match(r.out, /after destroy, the service stage's state still lists: google_cloud_run_v2_service\.verifier/);
    assert.ok(existsSync(join(w.stateDir, 'deployment.json')));
  });

  test('anything left in the final inventory, or a listing that fails, means not confirmed: state kept, exit 1; a disabled API is not a failure', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    w.cli.write('leftover-compute-addresses', `${name}-ip\n`);
    let r = await teardown(w);
    assert.equal(r.code, 1);
    assert.match(r.out, new RegExp(`NOT CONFIRMED: addresses remaining: ${name}-ip`));
    assert.ok(existsSync(join(w.stateDir, 'deployment.json')), 'the record is kept for the retry');
    rmSync(join(w.cli.dir, 'leftover-compute-addresses'));
    r = await teardown(w, { FAKE_INVENTORY_FAIL: 'iam-service-accounts' });
    assert.equal(r.code, 1);
    assert.match(r.out, /NOT CONFIRMED: service accounts could not be listed: ERROR: \(gcloud\) PERMISSION_DENIED/);
    r = await teardown(w, { FAKE_INVENTORY_DISABLED: 'service-extensions-authz-extensions' });
    assert.equal(r.code, 0, r.out);
  });

  test('a teardown lists what exists before removing it, the same way it confirms nothing is left, after a complete or a partial deployment', async (t) => {
    for (const partial of [false, true]) {
      const w = await world(t, partial ? { FAKE_BUILD_STATUSES: 'WORKING,FAILURE' } : {});
      const up = await deploy(w);
      assert.equal(up.code, partial ? 1 : 0, up.out);
      const name = json(join(w.stateDir, "deployment.json")).name as string;
      // What Google's APIs list for the deployment while it exists, and which stage's destroy removes it.
      w.cli.write('leftover-compute-addresses', `${name}-ip\n`);
      w.cli.write('leftover-storage-buckets', `${name}-build\n`);
      w.cli.write('iam-artifacts-repositories', `roles/artifactregistry.writer serviceAccount:${name}-build@p.iam.gserviceaccount.com\n`);
      w.cli.write('owned-bootstrap', 'leftover-compute-addresses\nleftover-storage-buckets\niam-artifacts-repositories\n');
      if (!partial) {
        w.cli.write('leftover-run-services', `${name}-verifier\n${name}-origin\n`);
        w.cli.write('owned-service', 'leftover-run-services\n');
      }
      const down = await teardown(w);
      assert.equal(down.code, 0, down.out);
      const before = down.out.slice(down.out.indexOf('before removal, listed by name:'), down.out.indexOf('stage: '));
      assert.match(before, new RegExp(`addresses: ${name}-ip`));
      assert.match(before, new RegExp(`storage buckets: ${name}-build`));
      assert.match(before, new RegExp(`grants on the repository: roles/artifactregistry.writer serviceAccount:${name}-build@`));
      if (partial) assert.doesNotMatch(before, /Cloud Run services/);
      else assert.match(before, new RegExp(`Cloud Run services: ${name}-verifier ${name}-origin`));
      // Listed before the first destroy.
      assert.ok(down.out.indexOf('before removal') < down.out.indexOf('stage: removing'), down.out);
      assert.match(down.out, /Confirmed: nothing named .* remains/);
      const last = json(join(w.stateDir, 'last-teardown.json'));
      assert.ok((last.found_before as string[]).includes(`addresses: ${name}-ip`), JSON.stringify(last));
      assert.deepEqual(last.remaining_after, []);
      assert.equal((last.removed as string[]).length, BOOTSTRAP_REMOVED.length + (partial ? 0 : SERVICE_RESOURCES.length));
      assert.deepEqual(last.kept_enabled_apis, ['compute.googleapis.com']);
    }
  });

  test('a listing that fails before removal is reported, not fatal; the final confirmation still decides', async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_INVENTORY_FAIL: 'compute-url-maps' });
    assert.equal(r.code, 1);
    assert.match(r.out, /URL maps: could not be listed: ERROR: \(gcloud\) PERMISSION_DENIED/);
    assert.match(r.out, /NOT CONFIRMED: URL maps could not be listed/);
    assert.equal(terraform(w.cli.calls()).filter((c) => c.args[0] === 'destroy').length, 2, 'removal went ahead');
  });

  test('project IAM bindings naming the deployment are part of the final confirmation', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    w.cli.write('iam-projects', `roles/viewer serviceAccount:${name}-build@p.iam.gserviceaccount.com\n`);
    const r = await teardown(w);
    assert.equal(r.code, 1);
    assert.match(r.out, new RegExp(`NOT CONFIRMED: project IAM bindings remaining: roles/viewer serviceAccount:${name}-build@`));
    // A login that may not read the project's IAM policy is told so; the teardown doesn't fail on it.
    rmSync(join(w.cli.dir, 'iam-projects'));
    const refused = await teardown(w, { FAKE_INVENTORY_FAIL: 'projects' });
    assert.equal(refused.code, 0, refused.out);
    assert.match(refused.out, /Note: project IAM bindings could not be listed \(the deployment grants none\): ERROR: \(gcloud\) PERMISSION_DENIED/);
  });

  test('a project IAM policy that cannot be read is recorded and reported as not inspected, never as confirmed', async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_INVENTORY_FAIL: 'projects' });
    assert.equal(r.code, 0, r.out);
    const confirmed = r.out.slice(r.out.indexOf('Confirmed: nothing named'));
    const listed = confirmed.slice(0, confirmed.indexOf('Not inspected'));
    assert.match(listed, /service accounts/);
    assert.doesNotMatch(listed, /project IAM bindings/, 'the confirmation names only what was listed');
    assert.match(confirmed, /Not inspected \(recorded in .*last-teardown\.json; this teardown doesn't confirm them\):\n  project IAM bindings: could not be listed: ERROR: \(gcloud\) PERMISSION_DENIED/);
    const last = json(join(w.stateDir, 'last-teardown.json'));
    assert.deepEqual(last.not_checked_after, [{ kind: 'project IAM bindings', reason: 'ERROR: (gcloud) PERMISSION_DENIED: fake' }]);
    assert.equal((last.checked_after as string[]).includes('project IAM bindings'), false);
    assert.equal((last.checked_after as string[]).length, 14);
    assert.deepEqual(last.remaining_after, []);
    // When it can be read, it is confirmed and named, and nothing is recorded as not inspected.
    const w2 = await deployed(t);
    const ok = await teardown(w2);
    assert.equal(ok.code, 0, ok.out);
    assert.match(ok.out, /in what was listed:\n(  .*\n)*  project IAM bindings\n/);
    assert.doesNotMatch(ok.out, /Not inspected/);
    const last2 = json(join(w2.stateDir, 'last-teardown.json'));
    assert.deepEqual(last2.not_checked_after, []);
    assert.deepEqual(last2.not_listed_before, []);
    assert.equal((last2.checked_after as string[]).at(-1), 'project IAM bindings');
  });

  test('repository and bucket grants that cannot be read are reported and recorded as not listed, not as empty; a missing repository or bucket has none', async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_IAM_FAIL: 'artifacts-repositories,storage-buckets' });
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /Not listed before removal \(removal goes ahead; the final confirmation still decides\):\n  grants on the repository: could not be listed: ERROR: \(gcloud\) PERMISSION_DENIED: fake policy read\n  grants on the build bucket: could not be listed: ERROR: \(gcloud\) PERMISSION_DENIED: fake policy read/);
    const last = json(join(w.stateDir, 'last-teardown.json'));
    assert.deepEqual(last.not_listed_before, [
      { kind: 'grants on the repository', reason: 'ERROR: (gcloud) PERMISSION_DENIED: fake policy read' },
      { kind: 'grants on the build bucket', reason: 'ERROR: (gcloud) PERMISSION_DENIED: fake policy read' },
    ]);
    // A repository and bucket that were never created (a partial deployment) have no grants: nothing to report.
    const w2 = await deployed(t);
    const gone = await teardown(w2, { FAKE_IAM_NOT_FOUND: 'artifacts-repositories,storage-buckets' });
    assert.equal(gone.code, 0, gone.out);
    assert.doesNotMatch(gone.out, /Not listed before removal/);
    assert.deepEqual(json(join(w2.stateDir, 'last-teardown.json')).not_listed_before, []);
  });

  test('a resource listing that fails before removal is recorded as not listed, not found', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    w.cli.write('leftover-compute-addresses', `${name}-ip\n`);
    w.cli.write('owned-bootstrap', 'leftover-compute-addresses\n');
    const r = await teardown(w, { FAKE_IAM_FAIL: 'projects' });
    assert.equal(r.code, 0, r.out);
    const last = json(join(w.stateDir, 'last-teardown.json'));
    assert.deepEqual(last.found_before, [`addresses: ${name}-ip`]);
    assert.deepEqual(last.not_listed_before, [{ kind: 'project IAM bindings', reason: 'ERROR: (gcloud) PERMISSION_DENIED: fake policy read' }]);
    assert.deepEqual(last.not_checked_after, [{ kind: 'project IAM bindings', reason: 'ERROR: (gcloud) PERMISSION_DENIED: fake policy read' }]);
  });

  test('state that cannot be read stops the teardown before anything is removed', async (t) => {
    const w = await deployed(t);
    const r = await teardown(w, { FAKE_TF_FAIL_STATE_BOOTSTRAP: '1' });
    assert.equal(r.code, 1);
    assert.match(r.out, /the bootstrap stage's state can't be read/);
    assert.equal(terraform(w.cli.calls()).some((c) => c.args[0] === 'destroy'), false);
  });

  test('without STATE_DIR or GOOGLE_CLOUD_PROJECT it refuses; with only STATE_DIR it reads the project from the state', async (t) => {
    const w = await deployed(t);
    const env = { ...w.env };
    delete env['GOOGLE_CLOUD_PROJECT'];
    const r = await run(TEARDOWN, { ...env, STATE_DIR: '' });
    assert.equal(r.code, 2);
    assert.match(r.out, /GOOGLE_CLOUD_PROJECT is required/);
    const ok = await run(TEARDOWN, env, { args: ['--yes'] });
    assert.equal(ok.code, 0, ok.out);
    assert.match(ok.out, /in project sandbox-project-1, region us-central1/);
  });

  test('an interrupted teardown keeps its state, releases its lock, and a rerun finishes', async (t) => {
    const w = await deployed(t);
    const name = json(join(w.stateDir, 'deployment.json')).name as string;
    const id = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    w.cli.write(`builds/${id}`, JSON.stringify({ statuses: ['WORKING'], subs: { _DEPLOYMENT: name } }));
    w.cli.write('ongoing', `${id} ${name}\n`);
    // The build never stops, and the cancel command interrupts teardown.sh itself, so the signal arrives while the script
    // waits on that command. (Bash 5.2 exits 2, not 143, when a trapped signal lands while it parses a `$(…)`.)
    const sticky = w.cli.read('bin/gcloud').replace("build.statuses = ['CANCELLED'];", "process.kill(process.ppid, 'SIGTERM');");
    writeFileSync(join(w.cli.bin, 'gcloud'), sticky, { mode: 0o755 });
    const interrupted = await run(TEARDOWN, w.env, { args: ['--yes'] });
    assert.equal(interrupted.code, 143, interrupted.out);
    assert.match(interrupted.out, /TEARDOWN NOT COMPLETE \(during: stopping image builds, exit 143\)/);
    assert.equal(locked(join(w.stateDir, '.lock')), false);
    assert.deepEqual(stateOf(w, 'service'), SERVICE_RESOURCES);
    w.cli.write(`builds/${id}`, JSON.stringify({ statuses: ['CANCELLED'], subs: { _DEPLOYMENT: name } }));
    const rerun = await teardown(w);
    assert.equal(rerun.code, 0, rerun.out);
  });
});
