// TEST ONLY. Fake `terraform`, `gcloud`, `curl`, `sleep` and `date` commands for running scripts/deploy.sh and
// scripts/teardown.sh with no cloud and no Terraform providers: SIMULATIONS, not Google Cloud or Terraform. They keep
// their state in files under one directory, record every call (arguments, and which credentials each one saw), and fail
// the operations a test asks them to. The clock is simulated too: `sleep` advances it instantly and `date +%s` reads it,
// so the scripts' bounded waits run out in milliseconds.

import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';

// `terraform -chdir=<infra/stage> <command> …`. The stage's "state" is the backend path given at init, one resource
// address per line. FAKE_TF_FAIL_<COMMAND>_<STAGE>=n makes the next n such commands fail; FAKE_TF_PARTIAL_<STAGE> is
// the state a failed apply leaves (addresses separated by commas); FAKE_TF_FAIL_LOG_<STAGE> names a file whose content a
// failed apply prints in place of the generic error. As Terraform does, relative paths (TF_DATA_DIR, the backend path, a
// -var-file) are taken from the -chdir directory.
const TERRAFORM = `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const dir = process.env.FAKE_CLI_STATE;
let args = process.argv.slice(2);
let stage = '';
let cwd = process.cwd();
if (args[0] && args[0].startsWith('-chdir=')) { cwd = path.resolve(args[0].slice(7)); stage = path.basename(cwd); args = args.slice(1); }
const command = args[0];
const data = process.env.TF_DATA_DIR && path.resolve(cwd, process.env.TF_DATA_DIR);
fs.appendFileSync(path.join(dir, 'calls'), JSON.stringify({ tool: 'terraform', stage, args, env: {
  GOOGLE_OAUTH_ACCESS_TOKEN: process.env.GOOGLE_OAUTH_ACCESS_TOKEN ?? null, TF_DATA_DIR: process.env.TF_DATA_DIR ?? null } }) + '\\n');
const failing = (name) => {
  const key = 'FAKE_TF_FAIL_' + name.toUpperCase() + '_' + stage.toUpperCase();
  const counter = path.join(dir, key);
  const budget = Number(process.env[key] ?? 0);
  const used = fs.existsSync(counter) ? Number(fs.readFileSync(counter, 'utf8')) : 0;
  if (used < budget) { fs.writeFileSync(counter, String(used + 1)); return true; }
  return false;
};
const backend = () => path.resolve(cwd, fs.readFileSync(path.join(data, 'backend'), 'utf8'));
const varFile = args.find((a) => a.startsWith('-var-file='));
if (varFile && !fs.existsSync(path.resolve(cwd, varFile.slice('-var-file='.length)))) { console.error('Error: Failed to read variables file'); process.exit(1); }
const write = (lines) => fs.writeFileSync(backend(), lines.length ? lines.join('\\n') + '\\n' : '');
if (command === 'init') {
  fs.mkdirSync(data, { recursive: true });
  const config = args.find((a) => a.startsWith('-backend-config=path='));
  if (!args.includes('-lockfile=readonly')) { console.error('fake terraform: init without -lockfile=readonly'); process.exit(1); }
  if (!config) { console.error('fake terraform: init without a backend path'); process.exit(1); }
  fs.writeFileSync(path.join(data, 'backend'), config.slice('-backend-config=path='.length));
  if (failing('init')) { console.error('fake terraform: init failed'); process.exit(1); }
  process.exit(0);
}
if (command === 'apply') {
  if (failing('apply')) {
    const partial = process.env['FAKE_TF_PARTIAL_' + stage.toUpperCase()];
    if (partial) write(partial.split(','));
    const log = process.env['FAKE_TF_FAIL_LOG_' + stage.toUpperCase()];
    console.log(log ? fs.readFileSync(log, 'utf8') : 'Error: fake apply failure in ' + stage);
    process.exit(1);
  }
  write(fs.readFileSync(path.join(dir, 'resources-' + stage), 'utf8').trim().split('\\n'));
  console.log('Apply complete! Resources: fake.');
  process.exit(0);
}
// show -json: each address in the state with the id (and the attributes the ownership check reads) the stage gives it,
// from the deployment's variables beside the state; tfvalues.json ({address: values}) replaces any of them.
if (command === 'show') {
  const file = backend();
  const lines = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\\n').filter(Boolean) : [];
  if (lines.length === 0) { process.stdout.write('{"format_version":"1.0"}'); process.exit(0); }
  const vars = JSON.parse(fs.readFileSync(path.join(path.dirname(file), 'terraform.tfvars.json'), 'utf8'));
  const n = vars.deployment_name, p = vars.project_id, r = vars.region, g = 'projects/' + p + '/global/';
  const loc = 'projects/' + p + '/locations/';
  const sa = (x) => ({ id: 'projects/' + p + '/serviceAccounts/' + n + '-' + x + '@' + p + '.iam.gserviceaccount.com', name: 'projects/' + p + '/serviceAccounts/' + n + '-' + x + '@' + p + '.iam.gserviceaccount.com', account_id: n + '-' + x, email: n + '-' + x + '@' + p + '.iam.gserviceaccount.com', project: p });
  const compute = (collection, x) => ({ id: g + collection + '/' + n + x, name: n + x, project: p });
  const located = (collection, where, x) => ({ id: loc + where + '/' + collection + '/' + n + x, name: n + x, location: where, project: p });
  const grant = { member: 'serviceAccount:' + n + '-build@' + p + '.iam.gserviceaccount.com' };
  const values = {
    'google_compute_global_address.edge': compute('addresses', '-ip'),
    'google_artifact_registry_repository.images': { id: loc + r + '/repositories/' + n, name: n, repository_id: n, location: r, project: p },
    'google_storage_bucket.build': { id: n + '-build', name: n + '-build', project: p },
    'google_service_account.build': sa('build'), 'google_service_account.verifier': sa('verifier'), 'google_service_account.origin': sa('origin'),
    'google_artifact_registry_repository_iam_member.build_writer': { ...grant, repository: loc + r + '/repositories/' + n, location: r, project: p },
    'google_storage_bucket_iam_member.build_objects': { ...grant, bucket: 'b/' + n + '-build' },
    'google_storage_bucket_iam_member.build_bucket_reader': { ...grant, bucket: 'b/' + n + '-build' },
    'google_cloud_run_v2_service.verifier': located('services', r, '-verifier'),
    'google_cloud_run_v2_service.origin': located('services', r, '-origin'),
    'google_compute_region_network_endpoint_group.verifier': { id: 'projects/' + p + '/regions/' + r + '/networkEndpointGroups/' + n + '-verifier-neg', name: n + '-verifier-neg', region: r, project: p },
    'google_compute_region_network_endpoint_group.origin': { id: 'projects/' + p + '/regions/' + r + '/networkEndpointGroups/' + n + '-origin-neg', name: n + '-origin-neg', region: r, project: p },
    'google_compute_backend_service.verifier': compute('backendServices', '-callout'),
    'google_compute_backend_service.origin': compute('backendServices', '-origin'),
    'google_compute_url_map.edge': compute('urlMaps', '-urlmap'),
    'google_compute_ssl_certificate.edge': compute('sslCertificates', '-cert'),
    'google_compute_target_https_proxy.edge': compute('targetHttpsProxies', '-https-proxy'),
    'google_compute_global_forwarding_rule.https': compute('forwardingRules', '-https'),
    'google_network_services_authz_extension.dnsid': located('authzExtensions', 'global', '-authz'),
    'google_network_security_authz_policy.dnsid': located('authzPolicies', 'global', '-authz-policy'),
  };
  const overrides = fs.existsSync(path.join(dir, 'tfvalues.json')) ? JSON.parse(fs.readFileSync(path.join(dir, 'tfvalues.json'), 'utf8')) : {};
  const resources = lines.map((address) => ({ address, mode: 'managed', type: address.split('.')[0], values: { ...(values[address.replace(/\\[.*$/, '')] ?? {}), ...(overrides[address] ?? {}) } }));
  process.stdout.write(JSON.stringify({ format_version: '1.0', values: { root_module: { resources } } }));
  process.exit(0);
}
// output: the fixture's outputs, named after the deployment the stage was applied for (its variables beside the state).
if (command === 'output') {
  const vars = path.join(path.dirname(backend()), 'terraform.tfvars.json');
  const name = fs.existsSync(vars) ? JSON.parse(fs.readFileSync(vars, 'utf8')).deployment_name : 'dnsid-gse-0a1b2c3d';
  process.stdout.write(fs.readFileSync(path.join(dir, 'outputs-' + stage + '.json'), 'utf8').replaceAll('dnsid-gse-0a1b2c3d', name));
  process.exit(0);
}
if (command === 'state' && args[1] === 'list') {
  if (failing('state')) { console.error('fake terraform: state unreadable'); process.exit(1); }
  const file = backend();
  if (fs.existsSync(file)) process.stdout.write(fs.readFileSync(file, 'utf8'));
  process.exit(0);
}
if (command === 'destroy') {
  if (failing('destroy')) { console.log('Error: fake destroy failure in ' + stage); process.exit(1); }
  if (process.env['FAKE_TF_DESTROY_KEEPS_' + stage.toUpperCase()]) process.exit(0);
  write([]);
  // owned-<stage>: the listing files (leftover-*, iam-*) of what this stage created, gone once it is destroyed.
  const owned = path.join(dir, 'owned-' + stage);
  if (fs.existsSync(owned)) for (const f of fs.readFileSync(owned, 'utf8').split('\\n').filter(Boolean)) fs.rmSync(path.join(dir, f), { force: true });
  console.log('Destroy complete!');
  process.exit(0);
}
console.error('fake terraform: unexpected ' + args.join(' '));
process.exit(99);
`;

// `gcloud …`. Builds live in files: builds/<id> holds the remaining status sequence (FAKE_BUILD_STATUSES, comma
// separated, consumed one per describe, the last one sticky) and the tagged image names from the submission.
const GCLOUD = `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const dir = process.env.FAKE_CLI_STATE;
const args = process.argv.slice(2).filter((a) => a !== '--quiet' && a !== '--verbosity=error');
const tokenFile = process.env.CLOUDSDK_AUTH_ACCESS_TOKEN_FILE ?? null;
let token = null, tokenMode = null;
if (tokenFile) { try { token = fs.readFileSync(tokenFile, 'utf8'); tokenMode = (fs.statSync(tokenFile).mode & 0o777).toString(8); } catch { token = 'UNREADABLE'; } }
fs.appendFileSync(path.join(dir, 'calls'), JSON.stringify({ tool: 'gcloud', args, tokenFile, token, tokenMode }) + '\\n');
const joined = args.join(' ');
const flag = (name) => (args.find((a) => a.startsWith('--' + name + '=')) ?? '').slice(name.length + 3);
const out = (text) => process.stdout.write(text);
const fail = (message, code = 1) => { process.stderr.write(message + '\\n'); process.exit(code); };
const builds = path.join(dir, 'builds');
fs.mkdirSync(builds, { recursive: true });
if (joined === 'auth application-default print-access-token') {
  if (tokenFile) fail('fake gcloud: minting an ADC token must not see a token file');
  if (!process.env.FAKE_ADC_TOKEN) fail('ERROR: (gcloud.auth.application-default.print-access-token) Could not automatically determine credentials.');
  out(process.env.FAKE_ADC_TOKEN + '\\n');
  process.exit(0);
}
if (args[0] === 'builds' && args[1] === 'submit') {
  if (process.env.FAKE_SUBMIT_FAIL) fail('ERROR: fake submit failure');
  const id = crypto.randomUUID();
  const subs = Object.fromEntries(flag('substitutions').split(',').map((kv) => kv.split('=')));
  const statuses = (process.env.FAKE_BUILD_STATUSES ?? 'QUEUED,WORKING,SUCCESS').split(',');
  fs.writeFileSync(path.join(builds, id), JSON.stringify({ statuses, subs, context: args[2] }));
  fs.appendFileSync(path.join(dir, 'submitted'), id + '\\n');
  // Cloud Build lists a build by its tags; cloudbuild.yaml tags each one with the deployment's name.
  fs.appendFileSync(path.join(dir, 'ongoing'), id + ' ' + subs._DEPLOYMENT + '\\n');
  out(id + '\\n');
  process.exit(0);
}
if (args[0] === 'builds' && (args[1] === 'describe' || args[1] === 'cancel')) {
  const file = path.join(builds, args[2]);
  if (!fs.existsSync(file)) fail('ERROR: NOT_FOUND');
  const build = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (args[1] === 'cancel') { build.statuses = ['CANCELLED']; fs.writeFileSync(file, JSON.stringify(build)); process.exit(0); }
  const status = build.statuses.length > 1 ? build.statuses.shift() : build.statuses[0];
  fs.writeFileSync(file, JSON.stringify(build));
  if (flag('format') === 'value(status)') { out(status + '\\n'); process.exit(0); }
  if (flag('format') === 'value(tags)') { out('dnsid-gse;' + build.subs._DEPLOYMENT + '\\n'); process.exit(0); }
  const digest = (name) => 'sha256:' + crypto.createHash('sha256').update(name).digest('hex');
  const images = status === 'SUCCESS' ? [build.subs._VERIFIER_IMAGE, build.subs._ORIGIN_IMAGE].map((name) => ({ name, digest: digest(name) })) : [];
  out(JSON.stringify({ id: args[2], status, results: { images } }));
  process.exit(0);
}
if (args[0] === 'builds' && args[1] === 'list') {
  if (process.env.FAKE_BUILDS_LIST_FAIL) fail('ERROR: fake list failure');
  const tag = flag('filter').replace(/^tags=/, '');
  const ongoing = fs.existsSync(path.join(dir, 'ongoing')) ? fs.readFileSync(path.join(dir, 'ongoing'), 'utf8').trim().split('\\n').filter(Boolean) : [];
  let listed = 0;
  for (const line of ongoing) { const [id, t] = line.split(' '); if (t === tag) { const b = JSON.parse(fs.readFileSync(path.join(builds, id), 'utf8')); if (!['SUCCESS','FAILURE','CANCELLED','TIMEOUT','INTERNAL_ERROR','EXPIRED'].includes(b.statuses[0])) { out(id + '\\n'); listed += 1; } } }
  if (listed === 0) process.stderr.write('Listed 0 items.\\n');
  process.exit(0);
}
if (args[0] === 'storage' && args[1] === 'cat') { out('fake build log: step validate failed\\n'); process.exit(0); }
if (args.includes('--format=json') && args.includes('list')) {
  const kind = args.slice(0, args.indexOf('list')).join('-');
  const file = path.join(dir, 'listing-' + kind + '.json');
  if (process.env.FAKE_LISTING_FAIL) fail('ERROR: fake listing failure');
  out(fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '[]');
  process.exit(0);
}
if (args.includes('get-iam-policy')) {
  // IAM bindings, one "role member" line each, from iam-<kind> (no file: no bindings).
  const kind = args.slice(0, args.indexOf('get-iam-policy')).join('-');
  if (process.env.FAKE_INVENTORY_FAIL === kind) fail('ERROR: (gcloud) PERMISSION_DENIED: fake');
  // FAKE_IAM_FAIL / FAKE_IAM_NOT_FOUND: comma-separated kinds whose policy read alone is refused / finds no resource.
  if ((process.env.FAKE_IAM_FAIL || '').split(',').includes(kind)) fail('ERROR: (gcloud) PERMISSION_DENIED: fake policy read');
  if ((process.env.FAKE_IAM_NOT_FOUND || '').split(',').includes(kind)) fail('ERROR: (gcloud) NOT_FOUND: fake resource');
  const file = path.join(dir, 'iam-' + kind);
  if (fs.existsSync(file)) out(fs.readFileSync(file, 'utf8'));
  process.exit(0);
}
// describe NAME: the resource as the project has it. described.json ({name: resource, or null for none}) replaces the
// default, which is a resource of that name labeled with the deployment its name starts with (none for other names).
if (args.includes('describe')) {
  const target = args[args.indexOf('describe') + 1].replace(/^gs:\\/\\//, '');
  const overrides = fs.existsSync(path.join(dir, 'described.json')) ? JSON.parse(fs.readFileSync(path.join(dir, 'described.json'), 'utf8')) : {};
  const owner = (target.match(/^dnsid-gse-[0-9a-f]{8}/) ?? [])[0];
  const found = target in overrides ? overrides[target] : owner ? { name: target, labels: { 'dnsid-deployment': owner, 'managed-by': 'terraform' } } : null;
  if (found === null) fail('ERROR: (gcloud) NOT_FOUND: ' + target + ' was not found');
  out(JSON.stringify(found));
  process.exit(0);
}
if (args.includes('list')) {
  const kind = args.slice(0, args.indexOf('list')).join('-');
  if (process.env.FAKE_INVENTORY_FAIL === kind) fail('ERROR: (gcloud) PERMISSION_DENIED: fake');
  if (process.env.FAKE_INVENTORY_DISABLED === kind) fail('ERROR: API [x.googleapis.com] has not been used in project 1 before or it is disabled.');
  const file = path.join(dir, 'leftover-' + kind);
  // Like gcloud, a note about an empty listing goes to stderr; only stdout lists resources.
  if (fs.existsSync(file)) out(fs.readFileSync(file, 'utf8'));
  else process.stderr.write('Listed 0 items.\\n');
  process.exit(0);
}
fail('fake gcloud: unexpected ' + joined, 99);
`;

// `curl` for Google's userinfo endpoint: the signed-in account is FAKE_ACCOUNT (default deployer@example.com); with
// FAKE_ACCOUNT_FAIL it fails as curl does on an HTTP error. The header file must carry the token gcloud has.
const CURL = `#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const header = (args[args.indexOf('-H') + 1] ?? '').replace(/^@/, '');
const sent = fs.existsSync(header) ? fs.readFileSync(header, 'utf8') : '';
fs.appendFileSync(path.join(process.env.FAKE_CLI_STATE, 'calls'), JSON.stringify({ tool: 'curl', args, bearer: sent.startsWith('Authorization: Bearer ') }) + '\\n');
if (process.env.FAKE_ACCOUNT_FAIL || !sent.startsWith('Authorization: Bearer ')) { process.stderr.write('curl: (22) The requested URL returned error: 401\\n'); process.exit(22); }
process.stdout.write(JSON.stringify({ sub: '1', email: process.env.FAKE_ACCOUNT ?? 'deployer@example.com', email_verified: true }));
`;

const SLEEP = `#!/usr/bin/env bash
clock="$FAKE_CLI_STATE/clock"
now="$(cat "$clock")"
echo $(( now + \${1%.*} )) > "$clock"
`;

const DATE = `#!/usr/bin/env bash
if [[ "$*" == "+%s" ]]; then cat "$FAKE_CLI_STATE/clock"; exit 0; fi
exec /bin/date "$@"
`;

export interface Call {
  readonly tool: 'terraform' | 'gcloud' | 'curl';
  readonly stage?: string;
  readonly args: string[];
  readonly env?: { GOOGLE_OAUTH_ACCESS_TOKEN: string | null; TF_DATA_DIR: string | null };
  readonly tokenFile?: string | null;
  readonly token?: string | null;
  readonly tokenMode?: string | null;
}

export interface FakeCli {
  readonly dir: string;
  readonly bin: string;
  calls(): Call[];
  write(name: string, content: string): void;
  read(name: string): string;
  exists(name: string): boolean;
}

export function fakeCli(t: TestContext): FakeCli {
  const dir = mkdtempSync(join(tmpdir(), 'fake-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  for (const [name, content] of [
    ['terraform', TERRAFORM],
    ['gcloud', GCLOUD],
    ['curl', CURL],
    ['sleep', SLEEP],
    ['date', DATE],
  ] as const) {
    writeFileSync(join(bin, name), content);
    chmodSync(join(bin, name), 0o755);
  }
  writeFileSync(join(dir, 'calls'), '');
  writeFileSync(join(dir, 'clock'), String(Math.floor(Date.now() / 1000)));
  return {
    dir,
    bin,
    calls: () =>
      readFileSync(join(dir, 'calls'), 'utf8')
        .split('\n')
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as Call),
    write: (name, content) => writeFileSync(join(dir, name), content),
    read: (name) => readFileSync(join(dir, name), 'utf8'),
    exists: (name) => existsSync(join(dir, name)),
  };
}
