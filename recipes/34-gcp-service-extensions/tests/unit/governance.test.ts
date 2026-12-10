// Governance configuration and production construction, offline. Production construction is inspected, not run against
// the network: what it trusts, what it refuses, and that it carries no test trust or transport exception.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';

import { LogRegistry, NoopLogReader, VerificationError } from '@dnsid-ai/sdk';
import { C2spTlogError, C2spTlogReader, InMemoryTrustedC2spCheckpointStore } from '@dnsid-ai/log-c2sp-tlog';

import {
  DEFAULT_TRUSTED_GOVERNANCE,
  GovernanceConfigError,
  PRODUCTION_BACKEND,
  RequestBoundCheckpointStore,
  StrictLogRegistry,
  SUPPORTED_LOG_METHODS,
  createProductionVerificationRuntime,
  createVerificationRuntime,
  FULL_SCAN_BACKEND,
  fullScanFetcher,
  LogEvidenceConfigError,
  logEvidenceFromSetting,
  governanceFromSetting,
  governancePolicy,
  sdkVerificationConfig,
} from '../../src/identity.ts';
import { SettingsError, pinsFromSetting, servedAuthoritiesFromSetting, settingsChanges, settingsFileToEnv } from '../../src/settings.ts';

const PIN = 'us-OdAPVLC_kogmmQhjwkqKyISO8JHgtBoyMozPsDqE';
// DNSID_SERVED_AUTHORITIES is required as well (src/settings.ts); what it holds doesn't matter to these tests.
const SANDBOX = { DNSID_TRUSTED_GOVERNANCE: 'dnsid-sandbox.io', DNSID_SERVED_AUTHORITIES: '203.0.113.10' };

describe('DNSID_TRUSTED_GOVERNANCE', () => {
  test('absent: refused (the quick start default is set by deploy.sh, never by the verifier)', () => {
    assert.throws(() => governanceFromSetting(undefined), /DNSID_TRUSTED_GOVERNANCE is required/);
    assert.equal(DEFAULT_TRUSTED_GOVERNANCE, 'dnsid-sandbox.io');
  });

  test('with DNSID_ENTITY_KEY_PINS: pins go to their governance entry; a pin for an untrusted governance ID is refused', () => {
    assert.deepEqual(governanceFromSetting('gov.example,other.example', pinsFromSetting(`Gov.example=${PIN}`)).entries, [
      { governanceId: 'gov.example', entityKeyThumbprints: [PIN] },
      { governanceId: 'other.example' },
    ]);
    assert.throws(() => governanceFromSetting('gov.example', pinsFromSetting(`third.example=${PIN}`)), /names a governance ID that is not trusted/);
  });

  test('a trailing dot or case on either side: the pin is attached, never dropped; a pin for no trusted organization is refused', () => {
    for (const [trust, pinned] of [['gov.example.org.', 'gov.example.org'], ['gov.example.org', 'Gov.Example.org.'], ['GOV.example.org.', 'gov.example.org.']] as const) {
      assert.deepEqual(governanceFromSetting(trust, pinsFromSetting(`${pinned}=${PIN}`)).entries, [{ governanceId: 'gov.example.org', entityKeyThumbprints: [PIN] }], `${trust} / ${pinned}`);
      assert.deepEqual(settingsFileToEnv({ entityKeyPins: { [pinned]: [PIN] } }, trust), { DNSID_ENTITY_KEY_PINS: `gov.example.org=${PIN}` });
    }
    assert.throws(() => pinsFromSetting(`gov.example.org=${PIN},gov.example.org.=${PIN}`), SettingsError);
    assert.throws(() => governanceFromSetting('gov.example.org.', pinsFromSetting(`example.org=${PIN}`)), /not trusted/);
    assert.throws(() => settingsFileToEnv({ entityKeyPins: { 'example.org.': [PIN] } }, 'gov.example.org.'), /does not trust/);
  });

  test('a list, trimmed and normalized', () => {
    assert.deepEqual(governanceFromSetting('dnsid-sandbox.io, Example.COM ,gov.example.org.').entries, [
      { governanceId: 'dnsid-sandbox.io' },
      { governanceId: 'example.com' },
      { governanceId: 'gov.example.org' },
    ]);
  });

  for (const [name, value] of [
    ['explicitly empty', ''],
    ['only whitespace', '   '],
    ['an empty item', 'a.example,,b.example'],
    ['a trailing comma', 'a.example,'],
    ['a leading comma', ',a.example'],
    ['a URL', 'https://a.example'],
    ['a path', 'a.example/x'],
    ['a port', 'a.example:443'],
    ['a single label', 'localhost'],
    ['an IPv4 address', '192.0.2.1'],
    ['a wildcard', '*.example.com'],
    ['inner whitespace', 'a example.com'],
    ['an underscore label', '_dnsid.example.com'],
    ['a duplicate', 'a.example, A.example'],
    ['a label over 63 octets', `${'a'.repeat(64)}.example`],
  ] as const) {
    test(`refuses ${name}`, () => {
      assert.throws(() => governanceFromSetting(value), GovernanceConfigError);
    });
  }

  test('the refusal does not echo the configured value', () => {
    assert.throws(
      () => governanceFromSetting('secret-looking-value.example/x'),
      (error: unknown) => error instanceof GovernanceConfigError && !error.message.includes('secret-looking'),
    );
  });
});

describe('typed governance policy with optional key pins', () => {
  test('accepts pins and freezes the policy', () => {
    const policy = governancePolicy([{ governanceId: 'gov.example', entityKeyThumbprints: [PIN] }, { governanceId: 'other.example' }]);
    assert.deepEqual(policy.entries, [
      { governanceId: 'gov.example', entityKeyThumbprints: [PIN] },
      { governanceId: 'other.example' },
    ]);
    assert.ok(Object.isFrozen(policy) && Object.isFrozen(policy.entries) && Object.isFrozen(policy.entries[0]));
    assert.ok(Object.isFrozen(policy.entries[0]?.entityKeyThumbprints));
  });

  test('refuses an empty list', () => {
    assert.throws(() => governancePolicy([]), GovernanceConfigError);
  });

  for (const [name, pins] of [
    ['an empty pin list', []],
    ['a malformed pin', ['not-a-thumbprint']],
    ['a non-canonical pin', [`${PIN.slice(0, 42)}F`]],
    ['duplicate pins', [PIN, PIN]],
  ] as const) {
    test(`refuses ${name}`, () => {
      assert.throws(() => governancePolicy([{ governanceId: 'gov.example', entityKeyThumbprints: [...pins] }]), GovernanceConfigError);
    });
  }

  test('a runtime cannot be built without a policy', () => {
    assert.throws(
      () => createVerificationRuntime({ governance: { entries: [] }, backend: PRODUCTION_BACKEND }),
      GovernanceConfigError,
    );
  });
});

describe('the SDK configuration each request gets', () => {
  test('trusted entities (never empty), DNSSEC auto unless set, status interval zero, and no transport section', () => {
    assert.equal(sdkVerificationConfig(governancePolicy([{ governanceId: 'gov.example' }]), 'required' as never).verification?.dnssecMode, 'required');
    const config = sdkVerificationConfig(
      governancePolicy([{ governanceId: 'gov.example', entityKeyThumbprints: [PIN] }, { governanceId: 'dnsid-sandbox.io' }]),
    );
    assert.deepEqual(config, {
      verification: {
        trustedEntities: [{ governanceId: 'gov.example', entityKeyThumbprints: [PIN] }, { governanceId: 'dnsid-sandbox.io' }],
        dnssecMode: 'auto',
        statusCheckInterval: 0,
      },
    });
    assert.equal('transport' in config, false);
    assert.equal('identity' in config, false);
  });
});

describe('production construction', () => {
  test('the runtime: the configured governance, the production backend, a per-process checkpoint store, the default limits', () => {
    const runtime = createProductionVerificationRuntime(SANDBOX);
    assert.deepEqual(runtime.governance.entries, [{ governanceId: 'dnsid-sandbox.io' }]);
    assert.equal(runtime.backend, PRODUCTION_BACKEND);
    assert.ok(runtime.checkpointStore instanceof InMemoryTrustedC2spCheckpointStore);
    assert.notEqual(createProductionVerificationRuntime(SANDBOX).checkpointStore, runtime.checkpointStore);
    assert.ok(Object.isFrozen(PRODUCTION_BACKEND) && Object.isFrozen(runtime));
    assert.deepEqual(runtime.limits, { signatureMaxAgeS: 300, signatureClockSkewS: 5, evidenceMaxAgeMs: 300_000, dnssecMode: 'auto' });
  });

  test('the security settings reach the runtime; out-of-range or malformed ones are refused, never defaulted', () => {
    const runtime = createProductionVerificationRuntime({
      ...SANDBOX,
      DNSID_TRUSTED_GOVERNANCE: 'gov.example',
      DNSID_ENTITY_KEY_PINS: `gov.example=${PIN}`,
      DNSID_DNSSEC_MODE: 'required',
      DNSID_SIGNATURE_MAX_AGE_S: '60',
      DNSID_SIGNATURE_CLOCK_SKEW_S: '0',
      DNSID_EVIDENCE_MAX_AGE_S: '120',
    });
    assert.deepEqual(runtime.governance.entries, [{ governanceId: 'gov.example', entityKeyThumbprints: [PIN] }]);
    assert.deepEqual(runtime.limits, { signatureMaxAgeS: 60, signatureClockSkewS: 0, evidenceMaxAgeMs: 120_000, dnssecMode: 'required' });
    for (const [name, value] of [
      ['DNSID_SIGNATURE_MAX_AGE_S', '301'],
      ['DNSID_SIGNATURE_MAX_AGE_S', '0'],
      ['DNSID_SIGNATURE_CLOCK_SKEW_S', '6'],
      ['DNSID_SIGNATURE_CLOCK_SKEW_S', '30'],
      ['DNSID_SIGNATURE_CLOCK_SKEW_S', '-1'],
      ['DNSID_EVIDENCE_MAX_AGE_S', '600'],
      ['DNSID_EVIDENCE_MAX_AGE_S', ''],
      ['DNSID_DNSSEC_MODE', 'off'],
      ['DNSID_ENTITY_KEY_PINS', 'gov.example=not-a-thumbprint'],
      ['DNSID_ENTITY_KEY_PINS', `gov.example=${PIN},gov.example=${PIN}`],
    ] as const) {
      assert.throws(() => createProductionVerificationRuntime({ ...SANDBOX, DNSID_TRUSTED_GOVERNANCE: 'gov.example', [name]: value }), SettingsError, `${name}=${value}`);
    }
    // The skew can only be tightened from its 5 s default.
    for (const skew of [0, 5]) {
      assert.equal(createProductionVerificationRuntime({ ...SANDBOX, DNSID_SIGNATURE_CLOCK_SKEW_S: String(skew) }).limits.signatureClockSkewS, skew);
    }
  });

  test("the deployment's settings file becomes the verifier's environment, validated the same way; unknown keys are refused", () => {
    assert.deepEqual(settingsFileToEnv({ entityKeyPins: { 'gov.example': [PIN] }, dnssecMode: 'validated', signatureMaxAgeSeconds: 120, signatureClockSkewSeconds: 2, evidenceMaxAgeSeconds: 60 }, 'gov.example'), {
      DNSID_ENTITY_KEY_PINS: `gov.example=${PIN}`,
      DNSID_DNSSEC_MODE: 'validated',
      DNSID_SIGNATURE_MAX_AGE_S: '120',
      DNSID_SIGNATURE_CLOCK_SKEW_S: '2',
      DNSID_EVIDENCE_MAX_AGE_S: '60',
    });
    assert.deepEqual(settingsFileToEnv({}, 'gov.example'), {});
    assert.deepEqual(settingsFileToEnv({ signatureClockSkewSeconds: 5 }, 'gov.example'), { DNSID_SIGNATURE_CLOCK_SKEW_S: '5' });
    // Starting from recorded settings: only what the file gives changes; null removes a setting or one ID's pins.
    const recorded = { DNSID_ENTITY_KEY_PINS: `gov.example=${PIN}`, DNSID_DNSSEC_MODE: 'validated', DNSID_SIGNATURE_MAX_AGE_S: '60' };
    const trusted = 'gov.example,other.example';
    assert.deepEqual(settingsFileToEnv({ evidenceMaxAgeSeconds: 120 }, trusted, recorded), { ...recorded, DNSID_EVIDENCE_MAX_AGE_S: '120' });
    assert.deepEqual(settingsFileToEnv({ entityKeyPins: { 'other.example': [PIN] } }, trusted, recorded), { ...recorded, DNSID_ENTITY_KEY_PINS: `gov.example=${PIN},other.example=${PIN}` });
    assert.deepEqual(settingsFileToEnv({ entityKeyPins: { 'gov.example': null }, dnssecMode: null }, trusted, recorded), { DNSID_SIGNATURE_MAX_AGE_S: '60' });
    assert.deepEqual(settingsFileToEnv({ entityKeyPins: null }, trusted, recorded), { DNSID_DNSSEC_MODE: 'validated', DNSID_SIGNATURE_MAX_AGE_S: '60' });
    assert.throws(() => settingsFileToEnv({}, 'other.example', recorded), /does not trust/);
    assert.deepEqual(settingsChanges(recorded, settingsFileToEnv({ dnssecMode: null, signatureMaxAgeSeconds: 30 }, trusted, recorded)), [
      `kept DNSID_ENTITY_KEY_PINS: gov.example=${PIN}`,
      'removed DNSID_DNSSEC_MODE (was validated; now the default)',
      'changed DNSID_SIGNATURE_MAX_AGE_S: 60 -> 30',
      'kept DNSID_SIGNATURE_CLOCK_SKEW_S: the default',
      'kept DNSID_EVIDENCE_MAX_AGE_S: the default',
    ]);
    for (const bad of [[], { maxAge: 10 }, { signatureMaxAgeSeconds: 900 }, { signatureClockSkewSeconds: 6 }, { signatureClockSkewSeconds: 30 }, { entityKeyPins: { 'other.example': [PIN] } }, { entityKeyPins: { 'gov.example': [] } }, { dnssecMode: true }]) {
      assert.throws(() => settingsFileToEnv(bad, 'gov.example'), SettingsError, JSON.stringify(bad));
    }
  });

  test('one check: scripts/deploy.sh refuses exactly what the verifier refuses at startup, and accepts what it accepts, normalized', (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'governance-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const file = join(dir, 'settings.json');
    const tool = (...args: string[]) => spawnSync(process.execPath, [fileURLToPath(new URL('../../scripts/lib/deploy-tool.ts', import.meta.url)), ...args], { encoding: 'utf8' });
    const accepted: string[] = [];
    for (const [name, trust, pins] of [
      ['pinned', 'gov.example', [PIN]],
      ['a trailing dot and upper case', 'Gov.Example.', undefined],
      ['an A-label', 'xn--bcher-kva.example', undefined],
      ['duplicate pins', 'gov.example', [PIN, PIN]],
      ['a 43-character thumbprint that is not canonical', 'gov.example', [`${PIN.slice(0, 42)}F`]],
      ['a governance ID twice', 'gov.example,GOV.example.', undefined],
      ["'--' in a label that is not an A-label", 'ab--c.example', undefined],
      ['an IP address', '192.0.2.1', undefined],
      ['an empty entry', 'gov.example,', undefined],
    ] as const) {
      writeFileSync(file, JSON.stringify(pins === undefined ? {} : { entityKeyPins: { 'gov.example': pins } }));
      const governance = tool('governance', trust);
      const deploy = governance.status === 0 && tool('settings', file, governance.stdout.trim(), '{}').status === 0;
      let startup = true;
      try {
        createProductionVerificationRuntime({ ...SANDBOX, DNSID_TRUSTED_GOVERNANCE: trust, ...(pins === undefined ? {} : { DNSID_ENTITY_KEY_PINS: `gov.example=${pins.join('+')}` }) });
      } catch {
        startup = false;
      }
      assert.equal(deploy, startup, `${name}: the deploy ${deploy ? 'accepts' : 'refuses'}, the verifier ${startup ? 'accepts' : 'refuses'}`);
      if (deploy) accepted.push(governance.stdout.trim());
    }
    assert.deepEqual(accepted, ['gov.example', 'gov.example', 'xn--bcher-kva.example']);
  });

  test('DNSID_LOG_EVIDENCE: unset or bundle is the production backend; full-scan the full-scan backend; anything else refused', () => {
    assert.equal(logEvidenceFromSetting(undefined), 'bundle');
    assert.equal(logEvidenceFromSetting('bundle'), 'bundle');
    assert.equal(logEvidenceFromSetting('full-scan'), 'full-scan');
    for (const bad of ['', 'FULL-SCAN', 'scan', ' full-scan']) assert.throws(() => logEvidenceFromSetting(bad), LogEvidenceConfigError, JSON.stringify(bad));
    assert.equal(createProductionVerificationRuntime(SANDBOX).backend, PRODUCTION_BACKEND);
    assert.equal(createProductionVerificationRuntime({ ...SANDBOX, DNSID_LOG_EVIDENCE: 'bundle' }).backend, PRODUCTION_BACKEND);
    const scan = createProductionVerificationRuntime({ ...SANDBOX, DNSID_LOG_EVIDENCE: 'full-scan' });
    assert.equal(scan.backend, FULL_SCAN_BACKEND);
    // Only the log registry differs: the same identity transport, trust and governance.
    assert.equal(FULL_SCAN_BACKEND.createIdentityVerifier, PRODUCTION_BACKEND.createIdentityVerifier);
    assert.equal(FULL_SCAN_BACKEND.transportContext, PRODUCTION_BACKEND.transportContext);
    assert.deepEqual(scan.governance.entries, [{ governanceId: 'dnsid-sandbox.io' }]);
    assert.throws(() => createProductionVerificationRuntime({ ...SANDBOX, DNSID_LOG_EVIDENCE: 'x' }), LogEvidenceConfigError);
  });

  test("the full-scan fetcher answers a stream-bundle request as the log's 404, without fetching it; everything else goes through", async () => {
    const fetched: string[] = [];
    const guarantees = { marker: true };
    const base = {
      securityGuarantees: () => guarantees,
      fetchBounded: async (url: string) => {
        fetched.push(url);
        return new Uint8Array([1]);
      },
    } as never;
    const fetcher = fullScanFetcher(base);
    assert.equal(fetcher.securityGuarantees(), guarantees as never);
    const bundle = 'https://log.example/streams/agent.example.org?format=bundle';
    await assert.rejects(fetcher.fetchBounded(bundle, 1024, { timeoutMs: 1000 }), (error: unknown) => {
      assert.ok(error instanceof C2spTlogError);
      assert.equal(error.status, 404);
      return true;
    });
    for (const url of ['https://log.example/checkpoint', 'https://log.example/tile/entries/000.p/1', 'https://log.example/streams/agent.example.org']) {
      assert.deepEqual(await fetcher.fetchBounded(url, 1024, { timeoutMs: 1000 }), new Uint8Array([1]));
    }
    assert.deepEqual(fetched, ['https://log.example/checkpoint', 'https://log.example/tile/entries/000.p/1', 'https://log.example/streams/agent.example.org']);
  });

  test('the log registry trusts only the SDK-bundled DNSid-managed logs; test trust and unknown logs are refused', async () => {
    const controller = new AbortController();
    const managed = await PRODUCTION_BACKEND.createLogRegistry({
      signal: controller.signal,
      trustedCheckpointStore: new RequestBoundCheckpointStore(new InMemoryTrustedC2spCheckpointStore(), controller.signal),
    });
    const registry = StrictLogRegistry.of(managed, SUPPORTED_LOG_METHODS);
    // The four managed logs (production, partners, staging, development), as the pinned SDK bundles them: read from its
    // own distribution, so the hosts are the SDK's, not copied here.
    const bundled = readFileSync(fileURLToPath(import.meta.resolve('@dnsid-ai/log-c2sp-tlog')), 'utf8');
    const prefixes = [...bundled.matchAll(/\{ scope: "public", logPrefix: "(https:\/\/[^"]+)"/g)].map((m) => m[1] as string);
    assert.equal(prefixes.length, 4, prefixes.join(' '));
    for (const prefix of prefixes) {
      assert.match(prefix, /^https:\/\/log\.(?:(?:partners|stg|dev)\.)?dnsid\.ai$/);
      assert.ok(registry.newReader(`c2sp-tlog:public:${prefix}#stream`) instanceof C2spTlogReader, prefix);
    }
    const partners = prefixes.find((prefix) => prefix.includes('//log.partners.')) as string;
    assert.ok(partners);
    for (const lr of [
      'c2sp-tlog:public:https://log-fixture.test#stream', // the tests' log
      `c2sp-tlog:testnet:${partners}#stream`, // a managed log under another scope
      `c2sp-tlog:public:${partners}.evil-example.test#stream`, // a host under a managed log's name
    ]) {
      assert.throws(() => registry.newReader(lr), VerificationError, lr);
    }
    controller.abort();
  });
});

describe('strict log registry', () => {
  test('refuses a method nobody registered, where the SDK registry hands back a NoopLogReader', () => {
    const plain = new LogRegistry();
    assert.ok(plain.newReader('example-log:x') instanceof NoopLogReader);
    const strict = StrictLogRegistry.of(plain, SUPPORTED_LOG_METHODS);
    assert.throws(() => strict.newReader('example-log:x'), VerificationError);
    assert.throws(() => strict.newReader('no-colon'), VerificationError);
  });

  test('keeps the refusal through snapshot(), which the identity verifier uses', () => {
    const strict = StrictLogRegistry.of(new LogRegistry(), SUPPORTED_LOG_METHODS);
    const copy = strict.snapshot();
    assert.ok(copy instanceof StrictLogRegistry);
    assert.throws(() => copy.newReader('example-log:x'), VerificationError);
  });
});

describe('DNSID_SERVED_AUTHORITIES', () => {
  test('normalized as the signature stage normalizes @authority: the host lowercased, the default port dropped, any other kept', () => {
    assert.deepEqual([...servedAuthoritiesFromSetting('203.0.113.10')], ['203.0.113.10']);
    assert.deepEqual(
      [...servedAuthoritiesFromSetting('API.Example.org,api.example.org:8443,203.0.113.10:443,[2001:DB8::1]')],
      ['api.example.org', 'api.example.org:8443', '203.0.113.10', '[2001:db8::1]'],
    );
  });

  test('absent, empty, padded, malformed or repeated: refused, the message naming the setting and the position, never the value', () => {
    const refused: [string | undefined, string][] = [
      [undefined, 'DNSID_SERVED_AUTHORITIES is required'],
      ['', 'DNSID_SERVED_AUTHORITIES is set but empty'],
      ['  ', 'DNSID_SERVED_AUTHORITIES is set but empty'],
      ['203.0.113.10,', 'DNSID_SERVED_AUTHORITIES entry 2 is empty or padded'],
      [' 203.0.113.10', 'DNSID_SERVED_AUTHORITIES entry 1 is empty or padded'],
      ['https://secret.example', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['secret.example/accounts', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['user@secret.example', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['secret.example?x', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['secret.example:99999', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['secret example', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['[secret', 'DNSID_SERVED_AUTHORITIES entry 1 is not a host with an optional port'],
      ['secret.example,SECRET.example:443', 'DNSID_SERVED_AUTHORITIES entry 2 is a duplicate'],
    ];
    for (const [value, message] of refused) {
      assert.throws(() => servedAuthoritiesFromSetting(value), (error: unknown) => error instanceof SettingsError && error.message === message && !/secret/i.test(error.message), String(value));
    }
  });

  test('the production runtime requires it and keeps it; without it the verifier does not start', () => {
    assert.deepEqual([...(createProductionVerificationRuntime(SANDBOX).servedAuthorities ?? [])], ['203.0.113.10']);
    const { DNSID_SERVED_AUTHORITIES: _, ...unset } = SANDBOX;
    assert.throws(() => createProductionVerificationRuntime(unset), (error: unknown) => error instanceof SettingsError && error.message === 'DNSID_SERVED_AUTHORITIES is required');
  });
});
