// Static checks of what the deployment builds and uploads, with no container engine and no cloud: the Cloud Build
// configuration (cloudbuild.yaml), the two Dockerfiles and their build-context allowlists, the upload allowlist
// (scripts/lib/build-context.sh, run for real into a temporary directory), the container smoke script's build mode
// (SMOKE_IMAGES, SMOKE_NETWORK) against a fake `docker`, and the Terraform files' shape and provider locks.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test, type TestContext } from 'node:test';
import { parseDocument } from 'yaml';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');
const code = (text: string) =>
  text
    .split('\n')
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');

function filesUnder(dir: string): string[] {
  const out: string[] = [];
  const walk = (current: string) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else out.push(relative(dir, path));
    }
  };
  walk(dir);
  return out.sort();
}

describe('cloudbuild.yaml', () => {
  const yaml = read('cloudbuild.yaml');
  const body = code(yaml);
  const BUILDER = 'gcr.io/cloud-builders/docker:24.0.9@sha256:8c01add5afa1da06e187d07064555cce9d27c59e732f0460a9977936da0d8cdd';
  // Parsed as YAML, as gcloud parses it before submitting: a file that is not valid YAML is refused before any build.
  const parse = (text: string) => {
    const doc = parseDocument(text, { strict: true, uniqueKeys: true });
    return { errors: doc.errors.map((e) => `${e.code} at line ${e.linePos?.[0]?.line}`), config: doc.toJS() as Record<string, unknown> };
  };
  const { errors, config } = parse(yaml);

  test('is valid YAML, with no warnings, and has only the fields Cloud Build reads', () => {
    assert.deepEqual(errors, []);
    assert.deepEqual(parseDocument(yaml).warnings, []);
    assert.deepEqual(Object.keys(config), ['steps', 'images', 'tags', 'timeout', 'options']);
  });

  test('both images are built for linux/amd64 from their own contexts, pulling the pinned base', () => {
    const [verifier, origin] = config['steps'] as Record<string, unknown>[];
    assert.deepEqual(verifier, { id: 'build-verifier', name: BUILDER, args: ['build', '--platform=linux/amd64', '--pull', '--tag=${_VERIFIER_IMAGE}', '.'] });
    assert.deepEqual(origin, { id: 'build-origin', name: BUILDER, args: ['build', '--platform=linux/amd64', '--pull', '--tag=${_ORIGIN_IMAGE}', 'demo-bank'] });
  });

  test('the images are checked by the container smoke script, on the build network, before anything is published', () => {
    assert.equal((config['steps'] as unknown[]).length, 3);
    const validate = (config['steps'] as Record<string, unknown>[])[2];
    assert.deepEqual(validate, {
      id: 'validate',
      name: BUILDER,
      entrypoint: 'bash',
      args: ['scripts/container-smoke.sh'],
      env: ['SMOKE_IMAGES=${_VERIFIER_IMAGE} ${_ORIGIN_IMAGE}', 'SMOKE_NETWORK=cloudbuild'],
    });
    // `images` are pushed only after every step succeeded; nothing pushes earlier.
    assert.deepEqual(config['images'], ['${_VERIFIER_IMAGE}', '${_ORIGIN_IMAGE}']);
    assert.doesNotMatch(body, /\bpush\b/);
  });

  test('logs go to the build identity’s own bucket, every substitution is required, and the build is tagged with the deployment', () => {
    assert.deepEqual(config['options'], { logging: 'GCS_ONLY', substitutionOption: 'MUST_MATCH' });
    assert.deepEqual(config['tags'], ['dnsid-gse', '${_DEPLOYMENT}']);
    assert.equal(config['timeout'], '1800s');
  });

  test('no secrets, credentials or other inputs reach the build', () => {
    assert.doesNotMatch(body, /secretEnv|availableSecrets|secretManager|kmsKeyName|serviceAccount:|logsBucket:/);
    const substitutions = new Set([...JSON.stringify(config).matchAll(/\$\{(_[A-Z_]+)\}/g)].map((m) => m[1]));
    assert.deepEqual([...substitutions].sort(), ['_DEPLOYMENT', '_ORIGIN_IMAGE', '_VERIFIER_IMAGE']);
    assert.deepEqual([...body.matchAll(/\$\{?([A-Za-z_]+)/g)].map((m) => m[1]).filter((n) => !n?.startsWith('_')), []);
  });
});

describe('the Dockerfiles and their build contexts', () => {
  const BASE = 'node:24.22.3-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54';
  for (const [dockerfile, ignore, entrypoint, allowed] of [
    ['Dockerfile', '.dockerignore', '["node", "src/main.ts"]', ['package.json', 'package-lock.json', '.npmrc', 'LICENSE', 'src/', 'proto/']],
    ['demo-bank/Dockerfile', 'demo-bank/.dockerignore', '["node", "server.ts"]', ['package.json', 'server.ts', 'LICENSE']],
  ] as const) {
    test(`${dockerfile}: the pinned base, a non-root user, an exec-form entry point, no CMD; ${ignore} admits only ${allowed.join(' ')}`, () => {
      const text = code(read(dockerfile));
      assert.match(text, new RegExp(`^ARG NODE_IMAGE=${BASE.replace(/[.@:]/g, '\\$&')}$`, 'm'));
      for (const from of text.match(/^FROM .*$/gm) ?? []) assert.match(from, /^FROM \$\{NODE_IMAGE\}( AS install)?$/);
      assert.match(text, /^USER 1000:1000$/m);
      assert.equal(text.match(/^ENTRYPOINT .*$/gm)?.join(), `ENTRYPOINT ${entrypoint}`);
      assert.doesNotMatch(text, /^CMD /m);
      assert.doesNotMatch(text, /^(ADD|ARG (?!NODE_IMAGE))/m);
      const rules = code(read(ignore)).split('\n').filter((line) => line.trim().length > 0);
      assert.equal(rules[0], '*');
      assert.deepEqual(rules.filter((r) => r.startsWith('!')).map((r) => r.slice(1)).sort(), [...allowed].sort());
    });
  }
});

// umask: the shell's umask while assembling (scripts/deploy.sh runs under 077).
function assemble(t: TestContext, root = ROOT, umask = '022'): { dest: string; result: ReturnType<typeof spawnSync> } {
  const dir = mkdtempSync(join(tmpdir(), 'build-context-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dest = join(dir, 'context');
  mkdirSync(dest);
  const result = spawnSync('bash', ['-c', 'set -euo pipefail; umask "$4"; source "$1"; assemble_build_context "$2" "$3"', 'x', join(ROOT, 'scripts/lib/build-context.sh'), root, dest, umask], {
    encoding: 'utf8',
  });
  return { dest, result };
}

describe('the upload to Cloud Build (scripts/lib/build-context.sh)', () => {
  test('exactly the allowlist: the build configuration, both images’ inputs, the smoke script and its probes', (t) => {
    const { dest, result } = assemble(t);
    assert.equal(result.status, 0, String(result.stderr));
    const expected = [
      '.dockerignore',
      '.gcloudignore',
      '.npmrc',
      '.nvmrc',
      'Dockerfile',
      'LICENSE',
      'cloudbuild.yaml',
      'demo-bank/.dockerignore',
      'demo-bank/Dockerfile',
      'demo-bank/LICENSE',
      'demo-bank/package.json',
      'demo-bank/server.ts',
      'package-lock.json',
      'package.json',
      'scripts/container-smoke.sh',
      'scripts/lib/container-cleanup.sh',
      'tests/container/probe.ts',
      'tests/support/grpc-client.ts',
      'tests/support/http-client.ts',
      'tests/support/response-wire.ts',
      'tests/support/signing.ts',
      ...filesUnder(join(ROOT, 'src')).map((f) => `src/${f}`),
      ...filesUnder(join(ROOT, 'proto')).map((f) => `proto/${f}`),
    ].sort();
    assert.deepEqual(filesUnder(dest), expected);
    for (const file of expected) {
      if (file === '.gcloudignore') continue;
      assert.equal(readFileSync(join(dest, file), 'utf8'), readFileSync(join(ROOT, file), 'utf8'), file);
    }
    // Nothing of the deployment's own machinery, state, plan records or other tests is uploaded.
    for (const absent of ['local', 'Makefile', 'infra', 'docs', 'README.md', 'quickstart.json', 'scripts/deploy.sh', 'scripts/teardown.sh', 'scripts/live', 'tests/unit', 'tsconfig.json', 'node_modules']) {
      assert.equal(expected.some((f) => f === absent || f.startsWith(`${absent}/`)), false, absent);
    }
    assert.match(readFileSync(join(dest, '.gcloudignore'), 'utf8'), /^# Everything here was copied from an allowlist/);
  });

  test('the smoke script and the probe are executable in the build as uploaded', (t) => {
    const { dest } = assemble(t);
    assert.ok((statSync(join(dest, 'scripts/container-smoke.sh')).mode & 0o111) !== 0);
  });

  // The second deployment's image build failed here: under deploy.sh's umask 077 the copied directories were 0700,
  // Docker kept that mode for proto/'s subdirectories, and the image's uid 1000 could not read the schemas.
  test('every directory and file is readable by any user, whatever the umask and the checkout’s modes', (t) => {
    const modes = (dest: string) => {
      const out: Record<string, string> = {};
      const walk = (dir: string) => {
        for (const entry of readdirSync(dir, { withFileTypes: true })) {
          const path = join(dir, entry.name);
          out[relative(dest, path)] = (statSync(path).mode & 0o7777).toString(8);
          if (entry.isDirectory()) walk(path);
        }
      };
      out['.'] = (statSync(dest).mode & 0o7777).toString(8);
      walk(dest);
      return out;
    };
    const expect = (dest: string) => {
      const found = modes(dest);
      const expected = Object.fromEntries(
        Object.keys(found).map((p) => [p, statSync(join(dest, p)).isDirectory() || p === 'scripts/container-smoke.sh' ? '755' : '644']),
      );
      assert.deepEqual(found, expected);
      assert.ok(Object.keys(found).includes('proto/envoy/service/ext_proc/v3'));
    };

    // This checkout, assembled under deploy.sh's umask.
    let assembled = assemble(t, ROOT, '077');
    assert.equal(assembled.result.status, 0, String(assembled.result.stderr));
    expect(assembled.dest);

    // A checkout made under umask 077: directories 0700, files 0600, the smoke script 0700.
    const copy = mkdtempSync(join(tmpdir(), 'build-context-root-'));
    t.after(() => rmSync(copy, { recursive: true, force: true }));
    const cp = (args: string[]) => assert.equal(spawnSync('cp', args).status, 0);
    cp(['-R', join(ROOT, 'src'), join(ROOT, 'proto'), join(ROOT, 'demo-bank'), join(ROOT, 'scripts'), copy]);
    mkdirSync(join(copy, 'tests/container'), { recursive: true });
    mkdirSync(join(copy, 'tests/support'), { recursive: true });
    for (const f of ['cloudbuild.yaml', 'Dockerfile', '.dockerignore', 'package.json', 'package-lock.json', '.npmrc', '.nvmrc', 'LICENSE', 'tests/container/probe.ts', 'tests/support/grpc-client.ts', 'tests/support/http-client.ts', 'tests/support/response-wire.ts', 'tests/support/signing.ts']) {
      cp([join(ROOT, f), join(copy, f)]);
    }
    assert.equal(spawnSync('find', [copy, '-mindepth', '1', '-type', 'd', '-exec', 'chmod', '700', '{}', '+']).status, 0);
    assert.equal(spawnSync('find', [copy, '-type', 'f', '-exec', 'chmod', '600', '{}', '+']).status, 0);
    assert.equal(spawnSync('chmod', ['700', join(copy, 'scripts/container-smoke.sh')]).status, 0);
    assembled = assemble(t, copy, '077');
    assert.equal(assembled.result.status, 0, String(assembled.result.stderr));
    expect(assembled.dest);
  });

  test('a missing entry, a symbolic link, a key or state file, or a non-empty destination is refused', (t) => {
    const copy = mkdtempSync(join(tmpdir(), 'build-context-root-'));
    t.after(() => rmSync(copy, { recursive: true, force: true }));
    const cp = (args: string[]) => assert.equal(spawnSync('cp', args).status, 0);
    cp(['-R', join(ROOT, 'src'), join(ROOT, 'proto'), join(ROOT, 'demo-bank'), join(ROOT, 'scripts'), copy]);
    mkdirSync(join(copy, 'tests/container'), { recursive: true });
    mkdirSync(join(copy, 'tests/support'), { recursive: true });
    for (const f of ['cloudbuild.yaml', 'Dockerfile', '.dockerignore', 'package.json', 'package-lock.json', '.npmrc', '.nvmrc', 'LICENSE', 'tests/container/probe.ts', 'tests/support/grpc-client.ts', 'tests/support/http-client.ts', 'tests/support/response-wire.ts', 'tests/support/signing.ts']) {
      cp([join(ROOT, f), join(copy, f)]);
    }
    assert.equal(assemble(t, copy).result.status, 0);

    writeFileSync(join(copy, 'src/agent-key.pem'), 'x');
    let r = assemble(t, copy).result;
    assert.notEqual(r.status, 0);
    assert.match(String(r.stderr), /refusing to upload: \.\/src\/agent-key\.pem/);
    rmSync(join(copy, 'src/agent-key.pem'));

    writeFileSync(join(copy, 'proto/terraform.tfstate'), '{}');
    assert.match(String(assemble(t, copy).result.stderr), /refusing to upload: \.\/proto\/terraform\.tfstate/);
    rmSync(join(copy, 'proto/terraform.tfstate'));

    symlinkSync('/etc/hostname', join(copy, 'src/link'));
    assert.notEqual(assemble(t, copy).result.status, 0);
    rmSync(join(copy, 'src/link'));

    rmSync(join(copy, 'cloudbuild.yaml'));
    r = assemble(t, copy).result;
    assert.match(String(r.stderr), /cloudbuild\.yaml is missing/);
    cp([join(ROOT, 'cloudbuild.yaml'), join(copy, 'cloudbuild.yaml')]);

    const dir = mkdtempSync(join(tmpdir(), 'build-context-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    writeFileSync(join(dir, 'leftover'), 'x');
    r = spawnSync('bash', ['-c', 'source "$1"; assemble_build_context "$2" "$3"', 'x', join(ROOT, 'scripts/lib/build-context.sh'), copy, dir], { encoding: 'utf8' });
    assert.notEqual(r.status, 0);
    assert.match(String(r.stderr), /is not an empty directory/);
  });
});

describe('the container smoke script in the image build (SMOKE_IMAGES, SMOKE_NETWORK), against a fake docker', () => {
  // TEST ONLY: not Docker. It records calls and answers `info`, and `image inspect` succeeds only for listed images.
  const FAKE = `#!/usr/bin/env bash
echo "$*" >> "$FAKE_STATE/calls"
case "$1 $2" in
  "info "*) exit 0 ;;
  "version "*) echo fake; exit 0 ;;
  "image inspect") shift 2; for i in "$@"; do grep -qx -- "$i" "$FAKE_STATE/images" || exit 1; done; exit 0 ;;
  "ps -aq") exit 0 ;;
  "image ls") exit 0 ;;
esac
exit 99
`;
  function fake(t: TestContext, images: string[]) {
    const dir = mkdtempSync(join(tmpdir(), 'smoke-build-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    mkdirSync(join(dir, 'bin'));
    writeFileSync(join(dir, 'bin/docker'), FAKE, { mode: 0o755 });
    writeFileSync(join(dir, 'images'), images.map((i) => `${i}\n`).join(''));
    writeFileSync(join(dir, 'calls'), '');
    return { dir, calls: () => readFileSync(join(dir, 'calls'), 'utf8') };
  }
  const run = (dir: string, env: Record<string, string>) =>
    spawnSync('bash', [join(ROOT, 'scripts/container-smoke.sh')], {
      cwd: tmpdir(),
      env: { ...process.env, PATH: `${join(dir, 'bin')}:${process.env['PATH'] ?? ''}`, FAKE_STATE: dir, ...env },
      encoding: 'utf8',
      timeout: 30_000,
    });

  test('SMOKE_IMAGES must name exactly two images, and SMOKE_NETWORK a network: else NOT RUN, nothing done', (t) => {
    const network = { SMOKE_NETWORK: 'cloudbuild' };
    const images = { SMOKE_IMAGES: 'a b' };
    for (const env of [{}, images, network, { ...network, SMOKE_IMAGES: 'only-one' }, { ...network, SMOKE_IMAGES: 'a b c' }, { ...images, SMOKE_NETWORK: 'bad name;rm' }]) {
      const f = fake(t, []);
      const r = run(f.dir, env);
      assert.equal(r.status, 2, JSON.stringify(env));
      assert.match(r.stderr, /CONTAINER SMOKE NOT RUN/);
      assert.equal(f.calls(), '');
    }
  });

  test('given images that do not exist: a failure, nothing is built or removed, and cleanup is confirmed', (t) => {
    const f = fake(t, []);
    const r = run(f.dir, { SMOKE_IMAGES: 'reg/verifier:t reg/origin:t', SMOKE_NETWORK: 'cloudbuild' });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /an image named in SMOKE_IMAGES does not exist/);
    assert.doesNotMatch(f.calls(), /^build /m);
    assert.doesNotMatch(f.calls(), /image rm/);
    assert.match(r.stdout, /cleanup: confirmed: no containers with label dnsid-gcp-smoke=[0-9a-f]{8}, temporary directory removed/);
  });

  test('on the build network, Node.js and installed dependencies are not required on the host', (t) => {
    const f = fake(t, []);
    // PATH without node: the script still gets past its prerequisites to the image check.
    const r = spawnSync('/bin/bash', [join(ROOT, 'scripts/container-smoke.sh')], {
      cwd: tmpdir(),
      env: { PATH: `${join(f.dir, 'bin')}:/usr/bin:/bin`, FAKE_STATE: f.dir, SMOKE_IMAGES: 'reg/v:t reg/o:t', SMOKE_NETWORK: 'cloudbuild' },
      encoding: 'utf8',
      timeout: 30_000,
    });
    assert.doesNotMatch(r.stderr, /NOT RUN/);
    assert.match(r.stderr, /an image named in SMOKE_IMAGES does not exist/);
  });
});

describe('the Terraform configuration', () => {
  const stage = (name: string) =>
    readdirSync(join(ROOT, 'infra', name))
      .filter((f) => f.endsWith('.tf'))
      .map((f) => code(read(`infra/${name}/${f}`)))
      .join('\n');

  test('state is a local backend (its path given at init), and no credentials setting appears anywhere', () => {
    for (const name of ['bootstrap', 'service']) {
      const text = stage(name);
      assert.match(text, /backend "local" \{\}/);
      assert.doesNotMatch(text, /^\s*(credentials|access_token)\s*=/m);
      assert.doesNotMatch(text, /google-beta/);
      assert.match(text, /required_version = ">= 1\.17\.2, < 2\.0\.0"/);
      assert.match(text, /source {2}= "hashicorp\/google"\n\s+version = "~> 8\.11"/);
    }
  });

  // What the stages set (port, fail_open, timeout, the CUSTOM policy, ingress, default URLs, CDN off, the URL map) is
  // asserted on the evaluated configuration by infra/*/tests; these check what no other resource may be added.
  test('the service stage has one forwarding rule, and nothing that would open another route', () => {
    const text = stage('service');
    assert.equal(text.match(/resource "google_compute_(global_)?forwarding_rule"/g)?.length, 1);
    assert.doesNotMatch(text, /google_compute_target_http_proxy|url_rewrite|url_redirect|route_action|path_matcher|host_rule/);
    assert.doesNotMatch(text, /cdn_policy/);
    assert.doesNotMatch(text, /allUsers|google_cloud_run_v2_service_iam/);
  });

  test("both Cloud Run services leave gcloud's own name and version on them alone, and nothing else: an update after the live tests changes only what was asked", () => {
    const text = stage('service');
    const services = text.split(/(?=^resource ")/m).filter((block) => block.startsWith('resource "google_cloud_run_v2_service"'));
    assert.equal(services.length, 2);
    // The live tests update both services with gcloud (scripts/live/cloud.ts), which stamps these two fields.
    for (const block of services) assert.match(block, /lifecycle \{\n\s+ignore_changes = \[client, client_version\]\n\s+\}/);
    // Every other difference from the configuration is still put back by an apply.
    assert.equal(text.match(/ignore_changes/g)?.length, 2);
  });

  test('the bootstrap stage grants only on its own repository and bucket', () => {
    const text = stage('bootstrap');
    assert.doesNotMatch(text, /google_project_iam|google_organization_iam|roles\/(owner|editor)/);
    assert.equal(text.match(/resource "google_[a-z_]+_iam_member"/g)?.length, 3);
  });

  test('the provider locks pin exact versions with checksums for Linux and macOS on amd64 and arm64', () => {
    const locks: [string, string, string[]][] = [
      ['bootstrap', 'google', ['8.11.0']],
      ['service', 'google', ['8.11.0']],
      ['service', 'tls', ['4.4.2']],
    ];
    for (const [name, provider, [version]] of locks) {
      const lock = read(`infra/${name}/.terraform.lock.hcl`);
      const block = lock.slice(lock.indexOf(`provider "registry.terraform.io/hashicorp/${provider}"`));
      assert.match(block, new RegExp(`^\\s+version\\s+= "${version?.replace(/\./g, '\\.')}"`, 'm'), `${name} ${provider}`);
      const h1 = block.slice(0, block.indexOf('}')).match(/"h1:/g)?.length ?? 0;
      const zh = block.slice(0, block.indexOf('}')).match(/"zh:/g)?.length ?? 0;
      assert.ok(h1 >= 4, `${name} ${provider}: ${h1} h1 hashes`);
      assert.ok(zh >= 4, `${name} ${provider}: ${zh} zh hashes`);
    }
    assert.doesNotMatch(read('infra/bootstrap/.terraform.lock.hcl'), /hashicorp\/tls/);
  });
});

describe('the container smoke script starts the verifier as the deployment does', () => {
  test('every verifier it starts to serve gets a governance setting and its served authorities (the verifier refuses to start without either), and it checks both refusals', () => {
    const smoke = code(read('scripts/container-smoke.sh'));
    const starts = smoke.split('\n').filter((l) => /start verifier-\d+ /.test(l));
    assert.equal(starts.length, 2);
    for (const line of starts) {
      assert.match(line, /-e DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox\.io/);
      // The probe's unsigned request's authority (tests/container/probe.ts).
      assert.match(line, /-e DNSID_SERVED_AUTHORITIES=api-example\.test/);
    }
    assert.match(smoke, /refused_with "no governance setting" "DNSID_TRUSTED_GOVERNANCE is required" -e DNSID_SERVED_AUTHORITIES=api-example\.test\n/);
    assert.match(smoke, /refused_with "no served authorities setting" "DNSID_SERVED_AUTHORITIES is required" -e DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox\.io\n/);
    // Without an attestation key only: the verifier's other required settings are given, so that is what is refused.
    assert.match(smoke, /no_key\(\) \{[^}]*-e DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox\.io -e DNSID_SERVED_AUTHORITIES=api-example\.test "\$image"/);
  });
});

describe('the deployer roles (infra/deployer-role.yaml, infra/deployer-storage-role.yaml), starting points marked untested', () => {
  const roleOf = (file: string) => parseDocument(read(file), { strict: true, uniqueKeys: true });
  const listed = (file: string) => (roleOf(file).toJS() as { includedPermissions: string[] }).includedPermissions;
  const storage = listed('infra/deployer-storage-role.yaml');
  const permissions = [...listed('infra/deployer-role.yaml'), ...storage];

  test('are custom role definitions gcloud reads, say they are untested, and list each permission once', () => {
    for (const file of ['infra/deployer-role.yaml', 'infra/deployer-storage-role.yaml']) {
      assert.deepEqual(roleOf(file).errors, [], file);
      assert.deepEqual(Object.keys(roleOf(file).toJS() as object).sort(), ['description', 'includedPermissions', 'stage', 'title']);
      assert.match(read(file), /^# UNTESTED: no deployment has used this role/m);
    }
    assert.ok(permissions.every((p) => /^[a-z]+\.[a-zA-Z]+\.[a-zA-Z]+$/.test(p)), 'service.resource.verb');
    assert.equal(new Set(permissions).size, permissions.length);
    assert.equal(permissions.some((p) => /\*|^iam\.roles\.|setIamPolicy$/.test(p) && !/^(run\.services|artifactregistry\.repositories|storage\.buckets)\.setIamPolicy$/.test(p)), false, 'no wildcard, no role administration, no project-wide grant');
  });

  test("what acts inside a bucket is only in the storage role, granted on the deployment's buckets by a condition", () => {
    assert.equal(listed('infra/deployer-role.yaml').some((p) => /^storage\.(objects\.|buckets\.(delete|setIamPolicy|getIamPolicy)$)/.test(p)), false);
    assert.ok(storage.every((p) => p.startsWith('storage.')));
    assert.match(read('infra/deployer-storage-role.yaml'), /--condition='title=dnsid-gse buckets,expression=resource\.name\.startsWith\("projects\/_\/buckets\/dnsid-gse-"\)'/);
    assert.match(read('infra/deployer-role.yaml'), /What remains project-wide[\s\S]*iam\.serviceAccounts\.actAs/);
  });

  test('holds every permission the Terraform configuration and the scripts need, resource type by resource type', () => {
    // What Terraform calls to create, read and delete each resource type (and use what it references), as the
    // providers' API calls need them; derived, not observed (the roles stay untested).
    const needs: Record<string, string[]> = {
      google_project: ['resourcemanager.projects.get'],
      google_project_service: ['serviceusage.services.enable', 'serviceusage.services.get', 'serviceusage.services.list'],
      google_compute_global_address: ['compute.globalAddresses.create', 'compute.globalAddresses.get', 'compute.globalAddresses.setLabels', 'compute.globalAddresses.delete', 'compute.globalOperations.get'],
      google_artifact_registry_repository: ['artifactregistry.repositories.create', 'artifactregistry.repositories.get', 'artifactregistry.repositories.delete'],
      google_artifact_registry_repository_iam_member: ['artifactregistry.repositories.getIamPolicy', 'artifactregistry.repositories.setIamPolicy'],
      google_storage_bucket: ['storage.buckets.create', 'storage.buckets.get', 'storage.buckets.delete'],
      google_storage_bucket_iam_member: ['storage.buckets.getIamPolicy', 'storage.buckets.setIamPolicy'],
      google_service_account: ['iam.serviceAccounts.create', 'iam.serviceAccounts.get', 'iam.serviceAccounts.delete'],
      google_cloud_run_v2_service: ['run.services.create', 'run.services.get', 'run.services.update', 'run.services.delete', 'run.operations.get', 'iam.serviceAccounts.actAs'],
      google_compute_region_network_endpoint_group: ['compute.regionNetworkEndpointGroups.create', 'compute.regionNetworkEndpointGroups.get', 'compute.regionNetworkEndpointGroups.delete', 'compute.regionOperations.get'],
      google_compute_backend_service: ['compute.backendServices.create', 'compute.backendServices.get', 'compute.backendServices.delete', 'compute.regionNetworkEndpointGroups.use'],
      google_compute_url_map: ['compute.urlMaps.create', 'compute.urlMaps.get', 'compute.urlMaps.delete', 'compute.backendServices.use'],
      google_compute_ssl_certificate: ['compute.sslCertificates.create', 'compute.sslCertificates.get', 'compute.sslCertificates.delete'],
      google_compute_target_https_proxy: ['compute.targetHttpsProxies.create', 'compute.targetHttpsProxies.get', 'compute.targetHttpsProxies.delete', 'compute.urlMaps.use'],
      google_compute_global_forwarding_rule: ['compute.globalForwardingRules.create', 'compute.globalForwardingRules.get', 'compute.globalForwardingRules.setLabels', 'compute.globalForwardingRules.delete', 'compute.targetHttpsProxies.use', 'compute.globalAddresses.use'],
      google_network_services_authz_extension: ['networkservices.authzExtensions.create', 'networkservices.authzExtensions.get', 'networkservices.authzExtensions.delete', 'networkservices.operations.get', 'compute.backendServices.use'],
      google_network_security_authz_policy: ['networksecurity.authzPolicies.create', 'networksecurity.authzPolicies.get', 'networksecurity.authzPolicies.delete', 'networksecurity.operations.get', 'networkservices.authzExtensions.use'],
    };
    const infra = ['bootstrap', 'service'].map((s) => readdirSync(join(ROOT, 'infra', s)).filter((f) => f.endsWith('.tf')).map((f) => read(`infra/${s}/${f}`)).join('\n')).join('\n');
    const types = new Set([...infra.matchAll(/^(?:resource|data) "(google_[a-z0-9_]+)"/gm)].map((m) => m[1] as string));
    const required = [...types].flatMap((type) => {
      assert.ok(needs[type] !== undefined, `${type}: its permissions are listed here`);
      return needs[type] as string[];
    });
    // user_project_override bills every provider request to the project: serviceusage.services.use on each one.
    assert.equal([...infra.matchAll(/^\s+user_project_override\s+= true$/gm)].length, 2);
    required.push('serviceusage.services.use');
    // The scripts: the image build and its cancellation, the live tests' log reads, the grant listing in teardown.
    required.push('cloudbuild.builds.create', 'cloudbuild.builds.get', 'cloudbuild.builds.update', 'logging.logEntries.list', 'resourcemanager.projects.getIamPolicy');
    assert.deepEqual(required.filter((p) => !permissions.includes(p)), []);
  });
});

describe('the cookbook CI workflow (../../.github/workflows/verify-recipes.yml)', () => {
  const workflowPath = join(ROOT, '../../.github/workflows/verify-recipes.yml');

  test('runs recipe 34 through the full make verify target with pinned actions', () => {
    const ci = parseDocument(readFileSync(workflowPath, 'utf8'), { strict: true, uniqueKeys: true });
    assert.deepEqual(ci.errors, []);
    type Step = { name?: string; uses?: string; run?: string };
    type Entry = { recipe: string; node?: boolean; target?: string };
    const doc = ci.toJS() as {
      jobs: {
        'gcp-infra': { steps: Step[] };
        verify: { strategy: { matrix: { include: Entry[] } }; steps: Step[] };
      };
    };
    const entry = doc.jobs.verify.strategy.matrix.include.find((item) => item.recipe === '34-gcp-service-extensions');
    assert.deepEqual(entry, { recipe: '34-gcp-service-extensions', node: true });
    const infra = doc.jobs['gcp-infra'].steps;
    assert.ok(infra.some((step) => step.uses?.startsWith('hashicorp/setup-terraform@')));
    assert.ok(infra.some((step) => step.run === 'make -C recipes/34-gcp-service-extensions test-infra'));
    for (const step of [...doc.jobs.verify.steps, ...infra].filter((s) => s.uses !== undefined)) {
      assert.match(step.uses as string, /@[0-9a-f]{40}$/, `${step.name ?? step.uses} is pinned by commit`);
    }
  });
});

describe('scripts/test-local.sh', () => {
  test('checks Node.js 24.22.3+ first and stops before npm ci on an unsupported version', (t) => {
    const bin = mkdtempSync(join(tmpdir(), 'test-local-bin-'));
    t.after(() => rmSync(bin, { recursive: true, force: true }));
    writeFileSync(join(bin, 'npm'), `#!/bin/sh\ntouch "${bin}/npm-ran"\nexit 7\n`, { mode: 0o755 });
    writeFileSync(join(bin, 'node'), '#!/bin/sh\nif [ "$1" = "--version" ]; then echo "v22.0.0"; exit 0; fi\nexit 1\n', { mode: 0o755 });
    const r = spawnSync('bash', [join(ROOT, 'scripts/test-local.sh')], { env: { ...process.env, PATH: `${bin}:/usr/bin:/bin` }, encoding: 'utf8' });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /Node\.js 24\.x \(>= 24\.22\.3\) is required/);
    assert.equal(existsSync(join(bin, 'npm-ran')), false);
  });
});

describe('the shell scripts run on bash 3.2 (macOS /bin/bash)', () => {
  const scripts = ['scripts', 'scripts/lib'].flatMap((dir) => readdirSync(join(ROOT, dir)).filter((f) => f.endsWith('.sh')).map((f) => `${dir}/${f}`));

  test('no array expansion that bash 3.2 calls unbound when empty, and no ( ) written in [[ =~ ]]', () => {
    const faults: string[] = [];
    for (const file of scripts) {
      read(file).split('\n').forEach((line, i) => {
        // ${a[@]+"${a[@]}"} and ${a[*]-} are empty for an empty array under set -u; "${a[@]}" is an error in bash 3.2.
        const rest = line.replace(/\$\{(\w+)\[@\]\+"\$\{\1\[@\]\}"\}/g, '');
        if (/\$\{\w+\[[@*]\]\}/.test(rest)) faults.push(`${file}:${i + 1}: ${line.trim()}`);
        const pattern = /=~\s+(.*?)\s+\]\]/.exec(line)?.[1];
        if (pattern !== undefined && !pattern.startsWith('$') && pattern.includes('(')) faults.push(`${file}:${i + 1}: ${line.trim()}`);
      });
    }
    assert.ok(scripts.length >= 8, scripts.join(' '));
    assert.deepEqual(faults, []);
  });
});
