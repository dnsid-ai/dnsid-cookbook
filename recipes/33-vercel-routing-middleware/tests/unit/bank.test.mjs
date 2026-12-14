// Demo Bank's own decisions (ADD-12, D-18): fixtures, no network.

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { accountOf, bank } from "../../demo-bank/bank.mjs";
import { uploadFiles, uploadHash } from "../../infra/upload.mjs";

const AGENT = "agent.partner.dnsid-edge-fixture.net";
const OTHER = "other.partner.dnsid-edge-fixture.net";

const call = (path, route, agent = AGENT, extra = {}) => bank(new Request(`https://bank.vercel.app${path}`, {
  headers: { ...(agent ? { "x-dnsid-verified-domain": agent } : {}), ...(route ? { "x-dnsid-route": route } : {}), ...extra }
}));

async function body(response, status) {
  assert.equal(response.status, status);
  assert.equal(response.headers.get("x-demo-bank"), "1");
  assert.equal(response.headers.get("cache-control"), "private, no-store");
  return response.json();
}

test("ADD-12: a verified agent sees only the account derived from its own domain", async () => {
  const own = accountOf(AGENT);
  assert.match(own.id, /^acct-[0-9a-f]{12}$/);
  assert.deepEqual(accountOf(AGENT), own, "stable, with no storage");
  const list = await body(await call("/api/accounts", "accounts"), 200);
  assert.deepEqual(list.accounts.map(a => a.id), [own.id]);
  assert.equal(list.agent, AGENT);
  assert.equal((await body(await call(`/api/accounts/${own.id}`, "account"), 200)).account.id, own.id);
});

test("ADD-12: another agent's account or acct-treasury is refused by Demo Bank, not the middleware", async () => {
  for (const id of [accountOf(OTHER).id, "acct-treasury"]) {
    assert.deepEqual(await body(await call(`/api/accounts/${id}`, "account"), 403), { denied_by: "demo-bank", reason: "NOT_ENTITLED" });
  }
});

test("D-18: Demo Bank serves only a request the middleware verified for the same route", async () => {
  for (const [path, route, agent] of [["/api/internal", "accounts", AGENT], ["/api/accounts", null, AGENT], ["/api/accounts", "accounts", null], ["/api/Accounts", "accounts", AGENT]]) {
    assert.equal((await body(await call(path, route, agent), 403)).reason, "ROUTE_MISMATCH", path);
  }
});

test("ADD-11: the upload holds only the middleware, Demo Bank and their sources", () => {
  const lines = fs.readFileSync(new URL("../../.vercelignore", import.meta.url), "utf8").split("\n").filter(l => l && !l.startsWith("#"));
  assert.deepEqual(lines, ["/*", "!middleware.js", "!api", "!src", "!demo-bank", "!package.json", "!package-lock.json", "!.npmrc"]);
  for (const file of fs.readdirSync(new URL("../../src", import.meta.url))) {
    assert.doesNotMatch(fs.readFileSync(new URL(`../../src/${file}`, import.meta.url), "utf8"), /dnsid local|DNSID_DNS_SERVER|DNSID_CA_BUNDLE|privateAddressHosts:\s*\[/, file);
  }
});

test("the recorded upload hash covers what is uploaded, and only that", t => {
  const root = fileURLToPath(new URL("../..", import.meta.url));
  const files = uploadFiles(root);
  for (const file of ["middleware.js", "api/accounts.js", "src/authorize.mjs", "demo-bank/bank.mjs", "package-lock.json", ".npmrc"]) assert.ok(files.includes(file), file);
  assert.deepEqual(files.filter(f => /^(tests|scripts|infra|docs)\//.test(f)), []);
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), "upload-"));
  t.after(() => fs.rmSync(copy, { recursive: true, force: true }));
  for (const file of [".vercelignore", ...files, "tests/unit/bank.test.mjs"]) {
    fs.mkdirSync(path.dirname(path.join(copy, file)), { recursive: true });
    fs.copyFileSync(path.join(root, file), path.join(copy, file));
  }
  const hash = uploadHash(copy);
  assert.equal(hash, uploadHash(root));
  fs.appendFileSync(path.join(copy, "tests/unit/bank.test.mjs"), "\n");
  assert.equal(uploadHash(copy), hash, "a file that isn't uploaded doesn't count");
  fs.appendFileSync(path.join(copy, "src/authorize.mjs"), "\n");
  assert.notEqual(uploadHash(copy), hash, "a changed source file does");
});

test("ADD-09: the SDK and its dependency graph are locked to the docs/security-model.md version, and Node.js 24.x is required", () => {
  const doc = fs.readFileSync(new URL("../../docs/security-model.md", import.meta.url), "utf8");
  const stated = new Set([...doc.matchAll(/\bSDK (\d+\.\d+\.\d+)\b/g)].map(match => match[1]));
  assert.equal(stated.size, 1, `docs/security-model.md should name one SDK version, names: ${[...stated].join(", ") || "none"}`);
  const [version] = stated;
  const lock = JSON.parse(fs.readFileSync(new URL("../../package-lock.json", import.meta.url), "utf8"));
  const pkg = JSON.parse(fs.readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
  const dnsid = Object.entries(lock.packages).filter(([name]) => name.includes("node_modules/@dnsid-ai/"));
  assert.ok(dnsid.length >= 8);
  for (const [name, entry] of dnsid) assert.equal(entry.version, version, name);
  assert.equal(pkg.engines.node, "24.x");
});
