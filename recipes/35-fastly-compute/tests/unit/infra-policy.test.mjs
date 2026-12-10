// The trusted-governance input on its way to the verifier: DNSID_TRUSTED_GOVERNANCE → Terraform's
// infra/policy.tf → the Config Store entry `trusted.accounts` → the verifier's policy. An entity-key pin is an RFC 7638
// base64url thumbprint and case-sensitive, so it must arrive byte for byte; the governance name is a DNS name, which the
// verifier normalizes. With Terraform on the PATH the real expression is evaluated by `terraform console`, and
// `terraform test` plans and applies the whole configuration against a mock Fastly provider (infra/tests/): the
// services' domains, the Config Store entries, the origin backend and the store links, with no account or login.
import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { fakePlatform, fixtureIdentity, fixtureStack, governanceKey, policyStore, signedRequest } from "../lib/fixtures.mjs";
import { cleaned, entriesBeforeApply, policyLines } from "../../scripts/lib/policy-plan.mjs";
import { loadPolicy } from "../../src/verifier/config.js";
import { handleRequest } from "../../src/verifier/handler.js";
import deployedProfile from "../../src/verifier/profile.deployed.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const infra = path.join(root, "infra");
const hasTerraform = spawnSync("terraform", ["version"], { stdio: "ignore" }).status === 0;

/** The RFC 7638 thumbprint of the fixture governance's entity key; a random key's has upper-case letters (2^-43 odds it hasn't). */
async function mixedCasePin(governance) {
  const { crv, kty, x, y } = (await governanceKey(governance)).entityKey;
  const pin = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify({ crv, kty, x, y })))).toString("base64url");
  assert.notEqual(pin, pin.toLowerCase(), "the fixture key's thumbprint has no upper-case letter");
  return pin;
}

/** The Config Store value Terraform makes of a route's input (accounts: trusted_governance; internal: restricted_governance). */
function terraformValue(input, route = "accounts") {
  const dir = mkdtempSync(path.join(tmpdir(), "dnsid-policy-tf-"));
  try {
    for (const f of ["variables.tf", "policy.tf"]) copyFileSync(path.join(infra, f), path.join(dir, f));
    const variable = route === "accounts" ? "trusted_governance" : "restricted_governance";
    return JSON.parse(execFileSync("terraform", ["console", "-var", `${variable}=${input}`], { cwd: dir, input: `local.trusted_${route}\n` }).toString().trim());
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function allowedWith(trustedEntry) {
  const identity = await fixtureIdentity("agent.example");
  const world = fakePlatform();
  world.publish(identity);
  const res = await handleRequest(await signedRequest(identity, "https://edge.example/accounts"), {
    platform: world.platform, openConfig: policyStore({ trusted: trustedEntry }), readOriginSecret: async () => "s".repeat(40),
    clientTls: "TLSv1.3", profile: deployedProfile, createStack: fixtureStack([identity]), log: () => {}
  });
  await res.text();
  return res;
}

describe("trusted governance from the Terraform input to the policy", () => {
  test("Terraform's own test of the configuration, against a mock Fastly provider", { skip: !hasTerraform && !process.env.CI && "terraform is not on the PATH" }, () => {
    assert.ok(hasTerraform, "terraform must be on PATH in CI");
    const dir = mkdtempSync(path.join(tmpdir(), "dnsid-infra-test-"));
    try {
      cpSync(infra, path.join(dir, "infra"), { recursive: true, filter: f => !f.includes(".terraform") || f.endsWith(".terraform.lock.hcl") });
      const opts = { cwd: path.join(dir, "infra"), env: { ...process.env, TF_DATA_DIR: path.join(dir, "data"), TF_IN_AUTOMATION: "1" }, encoding: "utf8" };
      execFileSync("terraform", ["init", "-backend=false", "-input=false", "-no-color"], opts);
      const out = execFileSync("terraform", ["test", "-no-color"], opts);
      assert.match(out, /Success! 9 passed, 0 failed/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the Terraform minimum is what infra/tests needs (mock_provider came in 1.7), and the README says the same", () => {
    const [, major, minor] = /required_version\s*=\s*">=\s*(\d+)\.(\d+)/.exec(readFileSync(path.join(infra, "versions.tf"), "utf8"));
    assert.ok(Number(major) > 1 || Number(minor) >= 7, `versions.tf says >= ${major}.${minor}`);
    assert.match(readFileSync(path.join(root, "README.md"), "utf8"), new RegExp(`Terraform ${major}\\.${minor} or later`));
  });

  test("a mixed-case pin reaches the verifier unchanged and the pinned identity is allowed; lower-cased, it's refused", async () => {
    const pin = await mixedCasePin("trusted.example");
    const entry = hasTerraform ? terraformValue(`Trusted.Example#${pin}`) : `Trusted.Example#${pin}`;
    assert.equal(entry, `Trusted.Example#${pin}`);
    const [route] = loadPolicy(policyStore({ trusted: entry })()).routes;
    assert.deepEqual(route.trustedEntities, [{ governanceId: "trusted.example", entityKeyThumbprints: [pin] }]);
    assert.equal((await allowedWith(entry)).status, 200);
    const lowered = pin.toLowerCase();
    const res = await allowedWith(`trusted.example#${lowered}`);
    assert.equal(res.status, 403);
    // Lower-casing can also break the last character's zero padding bits: then the pin isn't a thumbprint at all.
    assert.equal(res.headers.get("x-dnsid-reason"), /[AEIMQUYcgkosw048]$/.test(lowered) ? "untrusted_governance" : "config_unavailable");
  });

  test("the deploy-time checks agree with the verifier's loader on both routes' lists: check-trust exactly, Terraform's validation refuses all it refuses", { skip: !hasTerraform && !process.env.CI && "terraform is not on the PATH" }, () => {
    assert.ok(hasTerraform, "terraform must be on PATH in CI");
    const pin = `${"A".repeat(42)}E`;
    for (const route of ["accounts", "internal"]) for (const input of ["dnsid-sandbox.io", ` a.example , b.example#${pin}|${"B".repeat(42)}A `, "x.example.", "a.example,,b.example", "bücher.example",
      "a.example,A.Example.", "a.example#AbC_dEf-123", `a.example#${"A".repeat(42)}B`, "a.example#x#y", "a.example,a.example", `a.example#${pin},a.example`,
      "-a.example", "a..example", "_x.example", "1.2.3.4", "a.example:80", "bad name!", "", " , "]) {
      const entries = { host: "edge.example", origin_host: "origin.example", routes: "accounts,internal", "trusted.accounts": "a.example", "trusted.internal": "nobody.invalid", [`trusted.${route}`]: input.replaceAll(" ", "") };
      const loads = (() => { try { loadPolicy(key => entries[key] ?? null); return true; } catch { return false; } })();
      const args = route === "accounts" ? [input] : ["a.example", input];
      const checked = spawnSync(process.execPath, [path.join(root, "scripts/lib/check-trust.mjs"), ...args]).status === 0;
      assert.equal(checked, loads, `check-trust on ${route} ${JSON.stringify(input)}`);
      let terraform = true;
      try { terraformValue(input, route); } catch { terraform = false; }
      // Terraform takes non-ASCII names only in their xn-- form: the one place it refuses what the loader takes.
      assert.equal(terraform, loads && /^[\x00-\x7f]*$/.test(input), `Terraform on ${route} ${JSON.stringify(input)}`);
    }
  });

  test("before an apply from nothing, deploy.sh says every entry infra/main.tf will write, and guesses none", () => {
    const mainTf = readFileSync(path.join(infra, "main.tf"), "utf8");
    // As `terraform show -json` reports a plan from nothing: no entries (all known after apply), the variables as given.
    const fromNothing = variables => ({ variables, resource_changes: [{ address: "fastly_configstore_entries.policy", change: { before: null, after: { manage_entries: true }, after_unknown: { entries: true } } }] });
    // The input and the entries infra/tests/deployment.tftest.hcl applies against the mock provider.
    const input = " DNSid-Sandbox.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxA , other.example ";
    const lines = policyLines(fromNothing({ trusted_governance: { value: input }, restricted_governance: { value: "restricted.dnsid-edge.invalid" } }), mainTf);
    assert.deepEqual(lines.slice(1), [
      "== policy host: new: (known after apply)", "== policy origin_host: new: (known after apply)", "== policy routes: new: accounts,internal",
      "== policy trusted.accounts: new: DNSid-Sandbox.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxA,other.example", "== policy trusted.internal: new: restricted.dnsid-edge.invalid"
    ]);
    assert.match(lines[0], /^== policy: the plan doesn't hold the entries yet/);
    assert.match(readFileSync(path.join(infra, "tests/deployment.tftest.hcl"), "utf8"), /"trusted\.accounts" = "DNSid-Sandbox\.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxA,other\.example"/, "the same value Terraform's own test applies");
    if (hasTerraform) for (const value of [input, "a.example,,b.example", " , x.example. "]) assert.equal(cleaned(value), terraformValue(value), `cleaned as infra/policy.tf cleans ${JSON.stringify(value)}`);
    // An edited entries block (an own-API design): quoted strings as written, a pin's # kept, a comment dropped; what
    // can't be known before the apply is said so, never guessed. Without the plan's variables, the lists aren't either.
    const edited = mainTf.replace('"origin_host"      = local.origin_host', '"origin_host"      = "partner-api.example" # the API')
      .replace('"routes"           = "accounts,internal"', `"routes"           = "accounts,internal,reports"\n    "trusted.reports"  = "partner.example#${"A".repeat(42)}E" // pinned\n    "trusted.other"    = var.elsewhere`);
    assert.deepEqual(entriesBeforeApply(fromNothing({}), edited), {
      host: "(known after apply)", origin_host: "partner-api.example", routes: "accounts,internal,reports", "trusted.reports": `partner.example#${"A".repeat(42)}E`,
      "trusted.other": "(known after apply)", "trusted.accounts": "(known after apply)", "trusted.internal": "(known after apply)"
    });
    assert.match(policyLines(fromNothing({}), "no entries block here")[0], /couldn't be read: they are known only after the apply/);
    // Over a deployment the plan holds the entries, and nothing is read from main.tf.
    const over = { resource_changes: [{ address: "fastly_configstore_entries.policy", change: { before: { entries: { routes: "accounts", "trusted.accounts": "a.example", gone: "x" } }, after: { entries: { routes: "accounts", "trusted.accounts": "b.example", added: "y" } } } }] };
    assert.deepEqual(policyLines(over, "unused"), ["== policy added: new: y", "== policy gone: REMOVED (was x)", "== policy routes: kept: accounts", "== policy trusted.accounts: CHANGED: a.example -> b.example"]);
  });

  test("a pin that isn't a canonical base64url SHA-256 thumbprint is a configuration error, not an internal one", () => {
    assert.throws(() => loadPolicy(policyStore({ trusted: `trusted.example#${"A".repeat(42)}B` })()), { reason: "config_unavailable" });
    assert.doesNotThrow(() => loadPolicy(policyStore({ trusted: `trusted.example#${"A".repeat(42)}E` })()));
  });
});
