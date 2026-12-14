// ADD-10: the deploy driver (infra/vercel.mjs) against a stand-in Vercel
// CLI that keeps its projects in a file. Not evidence of Vercel's own answers.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { ownerCommand } from "../../infra/ownership.mjs";
import { unsetVariables } from "../../infra/settings.mjs";
import { allDeployments, inventoryProblem } from "../../scripts/lib/oracles.mjs";

const DRIVER = path.resolve(import.meta.dirname, "../../infra/vercel.mjs");
const DEPLOY_SH = path.resolve(import.meta.dirname, "../../scripts/deploy.sh");
const TEST_LIVE_SH = path.resolve(import.meta.dirname, "../../scripts/test-live.sh");

const STAND_IN = `#!/usr/bin/env node
const fs = require("node:fs");
const a = process.argv.slice(2).filter(x => !x.startsWith("--no"));
fs.appendFileSync(process.env.STANDIN_LOG, a.join(" ") + "\\n");
const projects = JSON.parse(fs.readFileSync(process.env.STANDIN_DB, "utf8"));
const save = () => fs.writeFileSync(process.env.STANDIN_DB, JSON.stringify(projects));
const dir = require("node:path").dirname(process.env.STANDIN_DB);
// As CLI 65.16.0 prints them: a 2xx with -i on stdout, anything else only on stderr, exit 1.
const http = (status, body) => status < 300
  ? console.log(\`HTTP \${status} OK\\ndate: \${new Date().toUTCString()}\\n\\n\${body ? JSON.stringify(body) : ""}\`)
  : (console.error(\`\\nError: \${body.error.message} (\${status})\`), process.exitCode = 1);
const deploys = fs.readFileSync(process.env.STANDIN_LOG, "utf8").split("\\n").filter(l => l.startsWith("deploy ")).length;
const url = n => \`dnsid-vercel-0123456789abcdef-d\${n}-acme.vercel.app\`;
// A deployment deleted (unless STANDIN_UNDELETABLE) is gone from the answers; the listing is newest first, one per page.
const deleted = process.env.STANDIN_UNDELETABLE ? [] : fs.readFileSync(process.env.STANDIN_LOG, "utf8").split("\\n").flatMap(l => l.match(/^api \\/v13\\/deployments\\/(dpl_\\d+) .*-X DELETE/)?.[1] ?? []);
const live = Array.from({ length: deploys }, (_, i) => deploys - i).filter(n => !deleted.includes("dpl_" + n));
// What the driver had recorded when it deleted a deployment (it must already name the new one).
const read = file => JSON.parse(fs.readFileSync(file, "utf8")).deployment_id;
if (a.includes("DELETE") && a[1].startsWith("/v13/")) fs.appendFileSync(process.env.STANDIN_LOG, \`recorded \${read(process.env.STATE_DIR + "/deployment.json")} \${read(process.env.DEPLOY_OUT)}\\n\`);
// Log entries as CLI 65.16.0's --json prints them (logs --help): {"type":"log","data":…} lines, then a summary.
const entry = message => console.log(JSON.stringify({ type: "log", data: { projectId: "prj_new", source: "function", message } }));
const summary = n => console.log(JSON.stringify({ type: "summary", recordsReturned: n, pagination: { hasMore: n >= 10000 || Boolean(process.env.STANDIN_LOGS_MORE), next: null } }));
// The deployment serving production (the readiness servers' production address answers from it): a deploy without
// --skip-domain, a promote (unless STANDIN_PROMOTE_STALE) or a rollback moves it.
const serve = id => fs.writeFileSync(dir + "/prod", id);
if (a[0] === "deploy" && process.env.STANDIN_DEPLOY_NO_ID) { console.error("Error: timed out"); process.exitCode = 1; }
else if (a[0] === "deploy") { if (!a.includes("--skip-domain")) serve("dpl_" + deploys); console.log(JSON.stringify({ deployment: { id: "dpl_" + deploys, url: url(deploys) } })); if (process.env.STANDIN_DEPLOY_FAIL) process.exitCode = 1; }
else if (a[0] === "promote" && process.env.STANDIN_PROMOTE_FAIL) { console.error("Error: promotion failed"); process.exitCode = 1; }
else if (a[0] === "rollback" && process.env.STANDIN_ROLLBACK_FAIL) { console.error("Error: rollback failed"); process.exitCode = 1; }
// STANDIN_ROLLBACK_STALE: the rollback answers, but production then serves none of the project's deployments.
else if (a[0] === "promote" || a[0] === "rollback") { if (a[0] === "rollback" || !process.env.STANDIN_PROMOTE_STALE) serve(a[0] === "rollback" && process.env.STANDIN_ROLLBACK_STALE ? "dpl_0" : a[1]); console.log("done"); }
else if (a[1]?.startsWith("/v13/deployments/")) {
  // STANDIN_FOREIGN_AFTER_PROMOTE: that deployment is another project's once this run has promoted.
  const id = a[1].split("/").pop(), log = fs.readFileSync(process.env.STANDIN_LOG, "utf8");
  deleted.includes(id) && !a.includes("DELETE") ? http(404, { error: { message: "Deployment not found" } })
    : http(200, { id, projectId: id === process.env.STANDIN_FOREIGN || (id === process.env.STANDIN_FOREIGN_AFTER_PROMOTE && log.lastIndexOf("\\npromote ") > log.lastIndexOf("\\nwhoami")) ? "prj_other" : "prj_new", alias: [] });
}
// As Vercel answers: a promotion leaves the deployment's own alias field empty, and its aliases are listed here.
else if (a[1]?.startsWith("/v2/deployments/") && a[1].endsWith("/aliases")) http(200, { aliases: [{ alias: "dnsid-vercel-0123456789abcdef-acme.vercel.app" }, { alias: "dnsid-vercel-0123456789abcdef.vercel.app" }] });
else if (a[1]?.startsWith("/v6/deployments")) {
  const until = Number(new URL(a[1], "https://x").searchParams.get("until") ?? Infinity), page = live.filter(n => n < until);
  http(200, { deployments: page.slice(0, 1).map(n => ({ uid: "dpl_" + n, url: url(n) })), pagination: { next: page.length > 1 ? page[0] : null } });
}
// A revoke removes the secret (logged as "bypass revoked"); a create makes one, unless STANDIN_NO_BYPASS.
else if (a[1]?.endsWith("/protection-bypass")) {
  if (fs.readFileSync(0, "utf8").includes('"revoke"')) { fs.rmSync(dir + "/bypass"); fs.appendFileSync(process.env.STANDIN_LOG, "bypass revoked\\n"); }
  else if (!process.env.STANDIN_NO_BYPASS) fs.writeFileSync(dir + "/bypass", "");
  http(200, {});
}
else if (a[0] === "logs" && process.env.STANDIN_LOGS_HANG) setTimeout(() => {}, 600000);
// The readiness servers' answers, in the logs of the deployment that gave them (none of the newest's with
// STANDIN_OLD_ANSWERS, none of the others' with STANDIN_REPLACED_LOST).
// A replaced deployment's logs also hold STANDIN_REPLACED_RECORDS records of its own (none unless set).
else if (a[0] === "logs" && process.env.STANDIN_SERVED) {
  const dpl = a[a.indexOf("--deployment") + 1], newest = dpl === "dpl_" + deploys;
  const old = newest ? [] : Array.from({ length: Number(process.env.STANDIN_REPLACED_RECORDS ?? 0) }, (_, i) => ({ id: "old" + (i + 1), decision: "DENY", code: "SIGNATURE_INVALID" }));
  const served = process.env[newest ? "STANDIN_OLD_ANSWERS" : "STANDIN_REPLACED_LOST"] ? [] : fs.readFileSync(process.env.STANDIN_SERVED, "utf8").split("\\n").filter(Boolean).map(l => JSON.parse(l)).filter(r => r.dpl === dpl);
  const ids = [...old, ...served];
  ids.forEach(({ id, decision, code, signer }) => entry(JSON.stringify({ event: "dnsid.authorization", decision, code, signer, requestId: id }))); summary(ids.length);
}
else if (a[0] === "whoami") console.log(JSON.stringify({ team: { id: "team_x", slug: "acme" } }));
// The first STANDIN_LOGS_FAIL log reads (counted over the whole test) fail, as when the logs haven't arrived.
else if (a[0] === "logs" && fs.readFileSync(process.env.STANDIN_LOG, "utf8").split("\\n").filter(l => l.startsWith("logs ")).length <= Number(process.env.STANDIN_LOGS_FAIL ?? 0)) { console.error("Error: no logs yet"); process.exitCode = 1; }
else if (a[0] === "logs") { const n = Number(process.env.STANDIN_LOG_ENTRIES ?? 1); for (let i = n; i > 0; i--) entry('{"event":"dnsid.authorization","decision":"DENY","code":"SIGNATURE_INVALID","requestId":"r1"}'); summary(n); }
else if (a[1] === "/v2/user") http(200, { user: { id: "u" } });
else {
  const method = a[a.indexOf("-X") + 1], key = a[1].split("/").pop();
  const found = projects.find(p => p.id === key || p.name === key);
  if (method === "POST" && process.env.STANDIN_TAKEN && !fs.existsSync(process.env.STANDIN_TAKEN)) { fs.writeFileSync(process.env.STANDIN_TAKEN, ""); http(409, { error: { message: "Project already exists" } }); }
  else if (method === "POST") { const name = a[a.indexOf("-f") + 1].slice(5); projects.push({ id: "prj_new", name, accountId: "team_x", createdAt: Date.now(), devCommand: a.find(x => x.startsWith("devCommand="))?.slice(11) }); save(); http(200, projects.at(-1)); }
  else if (method === "DELETE") { projects.splice(projects.indexOf(found), found ? 1 : 0); save(); http(204); }
  // STANDIN_BYPASS_READ_FAIL: the project can't be read once it has a bypass secret.
  else found && process.env.STANDIN_BYPASS_READ_FAIL && fs.existsSync(dir + "/bypass") ? http(500, { error: { message: "Internal error" } })
  : found ? http(200, { ...found, ...(fs.existsSync(dir + "/bypass") ? { protectionBypass: { "bypass-secret": { scope: "automation-bypass" } } } : {}) })
    : http(404, { error: { code: "not_found", message: "Project not found" } });
}
`;

const dirs = [];
after(() => { for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true }); });

function setup(projects) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "driver-"));
  dirs.push(dir);
  const bin = path.join(dir, "vercel");
  fs.writeFileSync(bin, STAND_IN, { mode: 0o755 });
  fs.writeFileSync(path.join(dir, "db.json"), JSON.stringify(projects));
  fs.writeFileSync(path.join(dir, "log"), "");
  const base = { VERCEL_BIN: bin, STANDIN_DB: path.join(dir, "db.json"), STANDIN_LOG: path.join(dir, "log"),
    DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io", STATE_DIR: path.join(dir, "state"), DEPLOY_OUT: path.join(dir, "state/deploy.json"), DEPLOY_EXPORT_MS: "0",
    CI: "true", DNSID_AGENT_ID: undefined, DNSID_AGENT_KEY_FILE: undefined }; // CI: no prompt, as the automated runs have it
  const run = (command, env = {}) => spawnSync(command.startsWith("deploy.sh") ? DEPLOY_SH : process.execPath, command.startsWith("deploy.sh") ? command.split(" ").slice(1) : [DRIVER, ...command.split(" ")], {
    encoding: "utf8", env: { ...process.env, ...base, ...env }
  });
  // The same, without blocking this process (for a stand-in server in it), stopped after 30 s.
  const start = (command, env = {}) => new Promise(resolve => {
    const child = spawn(process.execPath, [DRIVER, ...command.split(" ")], { env: { ...process.env, ...base, ...env } });
    setTimeout(() => child.kill(), 30000).unref();
    let out = "", err = "";
    child.stdout.on("data", c => { out += c; });
    child.stderr.on("data", c => { err += c; });
    child.on("close", (status, signal) => resolve({ status, signal, out, err }));
  });
  return {
    dir,
    bin,
    env: base,
    run,
    start,
    state: path.join(dir, "state/deployment.json"),
    projects: () => JSON.parse(fs.readFileSync(path.join(dir, "db.json"), "utf8")).map(p => p.id),
    calls: () => fs.readFileSync(path.join(dir, "log"), "utf8").trim().split("\n").filter(Boolean)
  };
}

const STARTED = "Tue, 17 Nov 2026 10:00:00 GMT";
const MARKER = "0f".repeat(16);
// A deployed project and the record that names it, as deploy.sh leaves them.
const OURS = { id: "prj_new", name: "n", accountId: "team_x", createdAt: 0, devCommand: ownerCommand(MARKER) };
const RECORD = { name: "n", team_id: "team_x", project_id: "prj_new", started_at: STARTED, owner_marker: MARKER, deployment_id: "dpl_2", endpoint: "https://n.vercel.app" };

// The production address and a new deployment's own, stood in for by two local servers. Each answers as the middleware
// and Demo Bank do (an unsigned request SIGNATURE_INVALID, a path with no route ROUTE_NOT_ALLOWED, a signed one 200 as
// the agent of its keyid) and writes the decision record, under its own request id, for the deployment that answered:
// the newest at its own address, the one serving production (the stand-in's "prod") at the other. With a "protected"
// file the own address answers 401 without the project's bypass secret. Returns the driver's environment, the agent
// included.
async function readiness(d) {
  const served = path.join(d.dir, "served"), key = path.join(d.dir, "agent.jwk");
  fs.writeFileSync(served, "");
  fs.writeFileSync(key, JSON.stringify(generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" })), { mode: 0o600 });
  const server = spawn(process.execPath, ["-e", `const fs = require("node:fs"), file = name => require("node:path").join(${JSON.stringify(d.dir)}, name); let n = 0;
    const newest = () => "dpl_" + fs.readFileSync(file("log"), "utf8").split("\\n").filter(l => l.startsWith("deploy ")).length;
    for (const who of ["own", "production"]) { const s = require("node:http").createServer((q, r) => {
      if (who === "own" && fs.existsSync(file("protected")) && q.headers["x-vercel-protection-bypass"] !== "bypass-secret") return r.writeHead(401).end();
      const dpl = who === "own" || !fs.existsSync(file("prod")) ? newest() : fs.readFileSync(file("prod"), "utf8"), id = "iad1::r" + ++n;
      const signer = q.headers["signature-input"]?.match(/keyid="([^#"]+)/)?.[1], route = q.url === "/api/accounts";
      // Another Host is refused REQUEST_UNSUPPORTED, unless a "foreign" file says to let it through as a signed one.
      const foreign = !q.headers.host.startsWith("127.0.0.1") && !fs.existsSync(file("foreign"));
      const record = { dpl, id, decision: route && signer && !foreign ? "ALLOW" : "DENY", code: foreign ? "REQUEST_UNSUPPORTED" : !route ? "ROUTE_NOT_ALLOWED" : signer ? undefined : "SIGNATURE_INVALID", signer };
      fs.appendFileSync(${JSON.stringify(served)}, JSON.stringify(record) + "\\n");
      if (record.decision === "ALLOW") return r.writeHead(200, { "x-demo-bank": "1", "x-vercel-id": id }).end(JSON.stringify({ agent: signer }));
      r.writeHead(403, { "x-dnsid-decision": "deny", "x-vercel-id": id }).end(JSON.stringify({ denied_by: "dnsid-edge", reason: record.code }));
    }).listen(0, "127.0.0.1", () => console.log(who + " " + s.address().port)); }`]);
  after(() => server.kill());
  const ports = {};
  await new Promise(resolve => server.stdout.on("data", data => {
    for (const [who, port] of String(data).trim().split("\n").map(line => line.split(" "))) ports[who] = port;
    if (ports.own && ports.production) resolve();
  }));
  return { STANDIN_SERVED: served, DEPLOY_READY_ORIGIN: `http://127.0.0.1:${ports.production}`, DEPLOY_STAGED_ORIGIN: `http://127.0.0.1:${ports.own}`,
    DEPLOY_READY_MS: "4000", DNSID_AGENT_ID: "agent.dnsid-sandbox.io", DNSID_AGENT_KEY_FILE: key };
}

test("ADD-10: a deploy interrupted after the create, before its id was recorded, is never overwritten; teardown removes only that project", () => {
  const d = setup([
    { id: "prj_before", name: "someone-elses", createdAt: Date.parse(STARTED) - 60000 },
    { id: "prj_orphan", name: "dnsid-vercel-0123456789abcdef", accountId: "team_x", createdAt: Date.parse(STARTED) + 2000, devCommand: ownerCommand(MARKER) }
  ]);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  const record = `${JSON.stringify({ name: "dnsid-vercel-0123456789abcdef", team_id: "team_x", started_at: STARTED, owner_marker: MARKER, phase: "creating" }, null, 2)}\n`;
  fs.writeFileSync(d.state, record);
  const retry = d.run("up");
  assert.equal(retry.status, 1);
  assert.match(retry.stderr, /already recorded.*creating.*teardown/);
  assert.equal(fs.readFileSync(d.state, "utf8"), record, "the recovery record is unchanged");
  assert.deepEqual(d.calls(), [], "nothing was created");
  const down = d.run("down");
  assert.equal(down.status, 0);
  assert.match(down.stdout, /no decision records to keep\.\n.*Deleting .*runtime logs go with it\.\n.*Removed project/, "what is lost is said before the delete");
  assert.deepEqual(d.projects(), ["prj_before"]);
  assert.deepEqual(d.calls().filter(c => c.includes("DELETE")), ["api /v9/projects/prj_orphan -i --raw -X DELETE --dangerously-skip-permissions --scope team_x"]);
  assert.equal(fs.existsSync(d.state), false);
  assert.match(d.run("down").stdout, /Nothing to remove/);

  // The same name, created after the start, with another marker or none (a competing create, or ours changed): never
  // deleted, and the record that may be its only trace is kept.
  for (const devCommand of [undefined, ownerCommand("1e".repeat(16))]) {
    const other = setup([{ id: "prj_other", name: "dnsid-vercel-0123456789abcdef", createdAt: Date.parse(STARTED) + 2000, devCommand }]);
    fs.mkdirSync(path.dirname(other.state), { recursive: true });
    fs.writeFileSync(other.state, record);
    const left = other.run("down");
    assert.equal(left.status, 1);
    assert.match(left.stderr, /\(prj_other\) .*marker .*\(missing or changed\): .* left alone and .*deployment\.json is kept\. If it is yours, delete it by hand \(node_modules\/\.bin\/vercel project rm dnsid-vercel-0123456789abcdef --confirm-name/);
    assert.deepEqual([other.projects(), fs.readFileSync(other.state, "utf8")], [["prj_other"], record]);
  }
});

test("ADD-10: a deploy stopped after the create records its project id whole; a second deploy refuses; teardown deletes that id", () => {
  const d = setup([]);
  assert.equal(d.run("up", { DEPLOY_STOP_AFTER: "create" }).status, 0);
  const state = JSON.parse(fs.readFileSync(d.state, "utf8"));
  assert.deepEqual([state.project_id, state.phase, state.team_id], ["prj_new", "created", "team_x"]);
  assert.match(state.owner_marker, /^[0-9a-f]{32}$/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(d.dir, "db.json"), "utf8"))[0].devCommand, ownerCommand(state.owner_marker), "the create sets the marker that is read back");
  assert.deepEqual(fs.readdirSync(path.dirname(d.state)), ["deployment.json"], "no partial state file left");

  assert.equal(d.run("up").status, 1);
  assert.equal(d.run("down").status, 0);
  assert.deepEqual(d.projects(), []);
});

test("ADD-10: a name refused with 409 is someone else's: nothing is recorded for it and a new name is created", () => {
  const d = setup([]);
  const taken = path.join(path.dirname(d.state), "../taken");
  const up = d.run("up", { DEPLOY_STOP_AFTER: "create", STANDIN_TAKEN: taken });
  assert.equal(up.status, 0, up.stderr);
  assert.match(up.stdout, /was taken \(409\).*\n.*Created project/);
  const posts = d.calls().filter(c => c.includes("-X POST")).map(c => c.split("name=")[1].split(" ")[0]);
  assert.equal(posts.length, 2);
  assert.equal(JSON.parse(fs.readFileSync(d.state, "utf8")).name, posts[1]);
  assert.equal(d.run("down").status, 0);
});

test("the configuration is validated before anything is created: an invalid or missing one makes no Vercel call", () => {
  for (const env of [{ DNSID_TRUSTED_GOVERNANCE: "" }, { DNSID_TRUSTED_GOVERNANCE: "buyer.example" }, { DNSID_DNSSEC_MODE: "off" },
    { DNSID_ENTITY_KEY_PINS: `other.dnsid-edge-fixture.net=${"A".repeat(43)}` }, { DNSID_SIGNATURE_MAX_AGE: "60" },
    { DNSID_ALLOWED_HOSTS: "api.dnsid-edge-fixture.net" }]) {
    const d = setup([]);
    const up = d.run("up", env);
    assert.equal(up.status, 1, JSON.stringify(env));
    assert.match(up.stderr, /Invalid configuration: .*Nothing was created/);
    assert.deepEqual(d.calls(), [], "no Vercel call at all");
    assert.equal(fs.existsSync(d.state), false);
  }
  const d = setup([]);
  const check = d.run("check", { DNSID_ALLOWED_HOSTS: "api.dnsid-edge-fixture.net" });
  assert.equal(check.status, 1);
  assert.match(check.stderr, /DNSID_ALLOWED_HOSTS is not supported by scripts\/deploy\.sh/);
  assert.match(check.stderr, /Leave DNSID_ALLOWED_HOSTS unset for staged updates/);
  assert.deepEqual(d.calls(), [], "no Vercel call on check");
});

test("the settings that are set, and only those, reach the deployment's environment", () => {
  const d = setup([]);
  const pins = `dnsid-sandbox.io=${"A".repeat(43)}`;
  const up = d.run("up", { DEPLOY_STOP_AFTER: "deploy", DNSID_ENTITY_KEY_PINS: pins, DNSID_DNSSEC_MODE: "required", DNSID_MAX_EVIDENCE_AGE_MS: " " });
  assert.equal(up.status, 0, up.stderr);
  const deploy = d.calls().find(c => c.startsWith("deploy "));
  assert.deepEqual(deploy.match(/--env \S+/g), ["--env DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox.io", `--env DNSID_ENTITY_KEY_PINS=${pins}`, "--env DNSID_DNSSEC_MODE=required"]);
  assert.equal(d.run("down").status, 0);
});

test("a misspelled setting is refused, naming the setting it was meant to be; check prints every effective setting", () => {
  const d = setup([]);
  const misspelled = d.run("check", { DNSID_SIGNATURE_MAX_AGE: "60" });
  assert.equal(misspelled.status, 1);
  assert.match(misspelled.stderr, /DNSID_SIGNATURE_MAX_AGE is not a setting \(did you mean DNSID_SIGNATURE_MAX_AGE_SECONDS\?\)/);

  // The scripts' own variables are known and never deployed.
  const check = d.run("check", { DNSID_SIGNATURE_MAX_AGE_SECONDS: "60", DNSID_AGENT_ID: "agent.dnsid-sandbox.io", DNSID_AGENT_KEY_FILE: "k.json" });
  assert.equal(check.status, 0, check.stderr);
  assert.deepEqual(check.stdout.trim().split("\n").slice(1, 6).map(line => line.replace("[vercel]   ", "")), [
    "DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox.io (set)", "DNSID_ENTITY_KEY_PINS=none (default)",
    "DNSID_SIGNATURE_MAX_AGE_SECONDS=60 (set)", "DNSID_MAX_EVIDENCE_AGE_MS=300000 (default)", "DNSID_DNSSEC_MODE=auto (default)"]);
  assert.doesNotMatch(check.stdout, /WARNING/);
  // The SDK's resolvers report DNSSEC UNKNOWN, so validated and required refuse every agent: said before anything is made.
  for (const mode of ["validated", "required"]) assert.match(d.run("check", { DNSID_DNSSEC_MODE: mode }).stdout, new RegExp(`WARNING: DNSID_DNSSEC_MODE=${mode} refuses EVERY agent`));
  // The variables the uploaded code reads that a deployment doesn't set are named; the recipe's own code reads none.
  for (const folder of ["api/orders", "src", "demo-bank"]) fs.mkdirSync(path.join(d.dir, folder), { recursive: true });
  fs.writeFileSync(path.join(d.dir, "api/orders/[id].js"), "const key = process.env.ORDERS_API_KEY;\n");
  fs.writeFileSync(path.join(d.dir, "src/orders.mjs"), "process.env[\"ORDERS_URL\"]; process.env.DNSID_DNSSEC_MODE; process.env.ORDERS_API_KEY;\n");
  assert.deepEqual([unsetVariables(d.dir), unsetVariables(path.resolve(import.meta.dirname, "../.."))], [["ORDERS_API_KEY (api/orders/[id].js)", "ORDERS_URL (src/orders.mjs)"], []]);

  // deploy.sh's npm ci, stood in for: the installed tree is left as it is.
  fs.writeFileSync(path.join(d.dir, "npm"), "#!/bin/sh\n", { mode: 0o755 });
  const defaulted = d.run("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: undefined, DEPLOY_STOP_AFTER: "create", PATH: `${d.dir}:${process.env.PATH}` });
  assert.equal(defaulted.status, 0, defaulted.stderr);
  assert.match(defaulted.stdout, /DNSID_TRUSTED_GOVERNANCE=dnsid-sandbox\.io \(default of scripts\/deploy\.sh\)[^]*Configuration valid\.[^]*Created project/);
  assert.deepEqual(d.calls().filter(c => !c.startsWith("whoami") && !c.startsWith("api")), []);
  assert.equal(d.run("down").status, 0);
});

test("logs prints the recorded deployment's decision records without its ids, with the pinned CLI's arguments", () => {
  const d = setup([]);
  assert.match(d.run("logs").stderr, /No deployment recorded/);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(path.join(path.dirname(d.state), "deploy.json"), JSON.stringify({ project_id: "prj_new", deployment_id: "dpl_1", team_id: "team_x" }));
  const read = d.run("logs 2026-11-18T00:00:00Z");
  assert.equal(read.status, 0, read.stderr);
  assert.deepEqual(read.stdout.trim().split("\n").map(line => JSON.parse(line)), [{ requestId: "r1", event: "dnsid.authorization", decision: "DENY", code: "SIGNATURE_INVALID" }]);
  assert.doesNotMatch(read.stdout + read.stderr, /(team|prj|dpl)_[A-Za-z0-9]/);
  assert.deepEqual(d.calls(), ["logs --project prj_new --deployment dpl_1 --since 2026-11-18T00:00:00Z --json --limit 10000 --scope team_x"], "no --query: the records are found by their marker");
  const none = d.run("logs", { STANDIN_LOG_ENTRIES: "0" });
  assert.equal(none.status, 1);
  assert.match(none.stderr, /no decision record since .*answered readiness with one/);
  assert.match(d.run("logs", { STANDIN_LOG_ENTRIES: "10000" }).stderr, /10000 decision records since .*; the 10000-entry limit was reached, so this may be incomplete/);
  assert.match(d.run("logs", { STANDIN_LOGS_MORE: "1" }).stderr, /1 decision records since .*; the 10000-entry limit was reached/, "the summary's hasMore");
});

test("deploy.sh says, before anything else, that it trusts the sandbox organization when no trust list is given", () => {
  const d = setup([]);
  const invalid = d.run("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: undefined, DNSID_DNSSEC_MODE: "off" });
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /^==> DNSID_TRUSTED_GOVERNANCE is not set, so this deployment trusts dnsid-sandbox\.io:\n==> EVERY active agent/);
  assert.match(invalid.stderr, /Invalid configuration: dnssecMode/);
  assert.deepEqual(d.calls(), []);
  // Routes of the reader's own (a copy of the driver's code with one added): no default trust; an explicit list works.
  const copy = path.join(d.dir, "own-api"), recipe = path.resolve(import.meta.dirname, "../..");
  for (const folder of ["infra", "src", "scripts/lib", "api", "demo-bank"]) fs.cpSync(path.join(recipe, folder), path.join(copy, folder), { recursive: true });
  const routes = path.join(copy, "src/routes.mjs");
  fs.writeFileSync(routes, fs.readFileSync(routes, "utf8").replace("ROUTES = Object.freeze([", 'ROUTES = Object.freeze([\n  { name: "invoices", pattern: /^\\/api\\/invoices$/ },'));
  const check = env => spawnSync(process.execPath, [path.join(copy, "infra/vercel.mjs"), "check"], { encoding: "utf8", env: { ...process.env, ...d.env, ...env } });
  const own = check({ DEPLOY_DEFAULT_TRUST: "1" });
  assert.equal(own.status, 1);
  assert.match(own.stderr, /src\/routes\.mjs has routes of your own \(invoices\), and DNSID_TRUSTED_GOVERNANCE isn't set: an API of your own gets no default trust list/);
  assert.equal(check({}).status, 0, "a trust list given explicitly");
  const empty = d.run("deploy.sh", { DNSID_TRUSTED_GOVERNANCE: "" });
  assert.equal(empty.status, 1);
  assert.doesNotMatch(empty.stderr, /trusts dnsid-sandbox/);
  assert.match(empty.stderr, /Invalid configuration: trustedEntities: required/);
  assert.deepEqual(d.calls(), []);
  // Those routes added to a deployment with deploy.sh's default trust: an update (a dry run here) needs the list set now.
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(d.state, JSON.stringify({ ...RECORD, default_trust: true, settings: { DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io" } }));
  fs.writeFileSync(d.env.STANDIN_DB, JSON.stringify([OURS]));
  const update = env => spawnSync(process.execPath, [path.join(copy, "infra/vercel.mjs"), "update", "--dry-run"], { encoding: "utf8", env: { ...process.env, ...d.env, ...env } });
  const inherited = update({ DNSID_TRUSTED_GOVERNANCE: undefined });
  assert.equal(inherited.status, 1);
  assert.match(inherited.stderr, /routes of your own \(invoices\), and DNSID_TRUSTED_GOVERNANCE isn't set now \(the recorded list is scripts\/deploy\.sh's default\): .*nothing was changed\./);
  assert.deepEqual(d.calls(), []);
  const chosen = update({});
  assert.equal(chosen.status, 0, chosen.stderr);
  assert.match(chosen.stdout, /Dry run, nothing changed/);
});

test("--update starts from the recorded settings: only what is set now changes, --remove resets one, each shown first; with nothing recorded it changes nothing", async () => {
  const d = setup([]);
  const none = d.run("update");
  assert.equal(none.status, 1);
  assert.match(none.stderr, /there is nothing to update/);
  assert.deepEqual(d.calls(), []);
  assert.equal(d.run("up", { DEPLOY_STOP_AFTER: "deploy", DEPLOY_DEFAULT_TRUST: "1" }).status, 0);
  const first = JSON.parse(fs.readFileSync(d.state, "utf8"));
  assert.equal(first.default_trust, true, "deploy.sh's default trust is recorded");
  const again = d.run("up");
  assert.equal(again.status, 1);
  assert.match(again.stderr, /already recorded.*scripts\/deploy\.sh --update/);
  const before = d.calls().length;
  assert.equal(d.run("update", { DNSID_DNSSEC_MODE: "off" }).status, 1, "an invalid update changes nothing");
  fs.writeFileSync(path.join(d.dir, "npm"), "#!/bin/sh\n", { mode: 0o755 }); // deploy.sh's npm ci, stood in for
  const script = d.run("deploy.sh --update", { DNSID_TRUSTED_GOVERNANCE: undefined, DNSID_DNSSEC_MODE: "off", PATH: `${d.dir}:${process.env.PATH}` });
  assert.equal(script.status, 1);
  assert.doesNotMatch(script.stderr, /trusts dnsid-sandbox/, "no default trust for an update");
  assert.match(script.stderr, /Invalid configuration: dnssecMode.*Nothing was changed/);
  assert.equal(d.calls().length, before);

  const ready = await readiness(d);
  const pins = `dnsid-sandbox.io=${"A".repeat(43)}`;
  assert.equal(d.run("update", { ...ready, DNSID_ENTITY_KEY_PINS: pins, DNSID_DNSSEC_MODE: "required" }).status, 0);
  const second = JSON.parse(fs.readFileSync(d.state, "utf8"));
  assert.equal(second.default_trust, undefined, "a trust list set at an update is a choice");
  // Only the signature window given now, and the DNSSEC mode removed: the pins stay although they aren't set again.
  const updated = d.run("update --remove DNSID_DNSSEC_MODE", { ...ready, DNSID_TRUSTED_GOVERNANCE: undefined, DNSID_SIGNATURE_MAX_AGE_SECONDS: "60" });
  assert.equal(updated.status, 0, updated.stderr);
  assert.deepEqual(updated.stdout.split("\n").slice(1, 6).map(line => line.replace("[vercel]   ", "")), [
    "DNSID_TRUSTED_GOVERNANCE: dnsid-sandbox.io (kept)", `DNSID_ENTITY_KEY_PINS: ${pins} (kept)`,
    "DNSID_SIGNATURE_MAX_AGE_SECONDS: changed (the default to 60)", "DNSID_MAX_EVIDENCE_AGE_MS: 300000 (default)",
    "DNSID_DNSSEC_MODE: removed (was required; now the default, auto)"]);
  const settings = { DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io", DNSID_ENTITY_KEY_PINS: pins, DNSID_SIGNATURE_MAX_AGE_SECONDS: "60" };
  const calls = d.calls().slice(before);
  assert.equal(calls.filter(c => c.includes("-X POST")).length, 0, "no project created");
  assert.deepEqual(calls.filter(c => c.startsWith("deploy ")).map(c => c.match(/--project (\S+)/)[1]), ["prj_new", "prj_new"]);
  assert.deepEqual(calls.filter(c => c.startsWith("deploy ")).at(-1).match(/--env \S+/g), Object.entries(settings).map(([k, v]) => `--env ${k}=${v}`));
  const state = JSON.parse(fs.readFileSync(d.state, "utf8"));
  assert.deepEqual([state.project_id, state.deployment_id, state.replaced_deployments], [first.project_id, "dpl_3", []]);
  assert.deepEqual(state.settings, settings);
  assert.deepEqual(state.history.map(h => [h.deployment_id, h.settings, h.upload_sha256]),
    [[first.deployment_id, first.settings, first.upload_sha256], [second.deployment_id, second.settings, second.upload_sha256]], "what each update replaced, for a rollback by hand");

  const refusedFrom = d.calls().length;
  for (const [args, env, message] of [["update --remove DNSID_DNSSEC_MODE", {}, /isn't in the recorded settings/], ["update --remove DNSID_X", {}, /not a setting/],
    ["update --remove DNSID_ENTITY_KEY_PINS", { DNSID_ENTITY_KEY_PINS: pins }, /both set and removed/], ["update --remove DNSID_TRUSTED_GOVERNANCE", { DNSID_TRUSTED_GOVERNANCE: undefined }, /not in DNSID_TRUSTED_GOVERNANCE. Nothing was changed/]]) {
    const refused = d.run(args, env);
    assert.equal(refused.status, 1, args);
    assert.match(refused.stderr, message);
  }
  fs.writeFileSync(d.state, "{ half a record");
  assert.match(d.run("update").stderr, /can't be read .*nothing was changed/);
  fs.writeFileSync(d.state, JSON.stringify({ ...state, settings: undefined }));
  assert.match(d.run("check --update").stderr, /records no settings .*nothing was changed/);
  assert.equal(d.calls().length, refusedFrom, "no Vercel call for any refused update");
  fs.writeFileSync(d.state, JSON.stringify(state));
  const reads = d.calls().filter(c => c.startsWith("logs ")).length, discarded = d.run("down --discard-logs", { STANDIN_LOG_ENTRIES: "0" });
  assert.equal(discarded.status, 0, discarded.stderr); assert.match(discarded.stdout, /aren't read, as --discard-logs asks[^]*Removed project/);
  assert.equal(d.calls().filter(c => c.startsWith("logs ")).length, reads, "--discard-logs reads no logs");
});

test("--update is checked at its own address, in its own decision records, before it is promoted; a failed check promotes nothing and keeps the record; the replaced deployments are deleted; the live test's inventory", async () => {
  const d = setup([]);
  assert.equal(d.run("up", { DEPLOY_STOP_AFTER: "deploy" }).status, 0);
  const first = JSON.parse(fs.readFileSync(d.state, "utf8"));
  const ready = await readiness(d);
  const update = env => d.start("update", { ...ready, ...env });
  const deployFile = path.join(d.dir, "state/deploy.json");
  const listing = () => allDeployments(until => JSON.parse(spawnSync(d.bin, ["api", `/v6/deployments?projectId=prj_new${until ? `&until=${until}` : ""}`],
    { encoding: "utf8", env: { ...process.env, ...d.env } }).stdout.split("\n\n")[1]));

  // The new deployment answers, but its own records don't show it (another deployment's answers): never promoted.
  const stale = await update({ STANDIN_OLD_ANSWERS: "1", DNSID_SIGNATURE_MAX_AGE_SECONDS: "60" });
  assert.equal(stale.status, 1);
  assert.match(stale.err, /The new deployment dpl_2 was not promoted: .*refused 403 SIGNATURE_INVALID \(last: 403 SIGNATURE_INVALID from the middleware, not yet in the decision records of dpl_2\)[^]*Production still serves dpl_1 with the recorded settings/);
  assert.match(stale.err, /dpl_2 was deleted \(its decision records kept first\), so its own address no longer serves it\./);
  assert.match(stale.err, /no longer serves it\. Correct what failed and run scripts\/deploy\.sh --update again, or scripts\/teardown\.sh/, "nothing is left for the next update to delete");
  assert.deepEqual(d.calls().filter(c => c.includes("DELETE") || c.startsWith("promote dpl_2")).map(c => c.split(" ").slice(0, 2).join(" ")), ["api /v13/deployments/dpl_2"], "never promoted; deleted, so its own address stops serving it");
  assert.ok(d.calls().findIndex(c => c.startsWith("logs ") && c.includes("--deployment dpl_2 ")) < d.calls().findIndex(c => c.includes("dpl_2 ") && c.includes("-X DELETE")), "its records are read before its delete");
  const kept = JSON.parse(fs.readFileSync(d.state, "utf8"));
  assert.deepEqual([kept.deployment_id, kept.settings, kept.upload_sha256, kept.pending_deployment], [first.deployment_id, first.settings, first.upload_sha256, undefined]);
  assert.equal(fs.existsSync(deployFile), false, "no deployment details written for a deployment that never answered");
  // A deploy that fails with a deployment made: recorded, so the next update deletes it.
  assert.equal((await update({ STANDIN_DEPLOY_FAIL: "1" })).status, 1);
  assert.deepEqual(JSON.parse(fs.readFileSync(d.state, "utf8")).pending_deployment, "dpl_3");

  // Its own address behind Deployment Protection: reached with the project's bypass secret, made once, never printed.
  fs.writeFileSync(path.join(d.dir, "protected"), "");
  const done = await update({});
  assert.equal(done.status, 0, done.err);
  assert.match(done.out, /Adding a Protection Bypass for Automation secret[^]*Promoting dpl_4 to production[^]*Deleting the 2 deployment\(s\) this update replaced[^]*a request signed by agent\.dnsid-sandbox\.io is let through to Demo Bank/);
  assert.doesNotMatch(done.out + done.err, /bypass-secret/);
  const calls = d.calls(), promote = calls.indexOf("promote dpl_4 --yes --timeout 3m --scope team_x");
  assert.ok(promote > calls.findIndex(c => c.startsWith("logs ") && c.includes("--deployment dpl_4 ")), "promoted only after its own records were read");
  const deploy = JSON.parse(fs.readFileSync(deployFile, "utf8"));
  assert.deepEqual([deploy.deployment_id, deploy.replaced_deployments, deploy.history.map(h => h.deployment_id)], ["dpl_4", [], ["dpl_1"]]);
  assert.deepEqual(d.calls().filter(c => c.includes("-X DELETE")).map(c => c.split("/")[3].split(" ")[0]), ["dpl_2", "dpl_3", "dpl_1"]);
  assert.deepEqual([...new Set(d.calls().filter(c => c.startsWith("recorded ")))], ["recorded dpl_4 dpl_4"], "both new records are saved before anything is deleted");
  const inode = fs.statSync(deployFile).ino;
  // The live test's inventory (deny-bypass-deployment-url), over the listing's pages: this deployment only.
  assert.deepEqual(listing(), [{ id: "dpl_4", url: "dnsid-vercel-0123456789abcdef-d4-acme.vercel.app", state: undefined }]);
  assert.equal(inventoryProblem(listing(), deploy), undefined);

  // A replaced deployment that survives its delete is recorded, fails the update and the inventory.
  const survives = await update({ STANDIN_UNDELETABLE: "1" });
  assert.equal(survives.status, 1);
  assert.match(survives.err, /1 replaced deployment\(s\) still answer after delete/);
  const left = JSON.parse(fs.readFileSync(deployFile, "utf8"));
  assert.deepEqual([left.deployment_id, left.replaced_deployments], ["dpl_5", ["dpl_4"]]);
  assert.notEqual(fs.statSync(deployFile).ino, inode, "deploy.json is replaced whole (written aside, then renamed), as deployment.json is");
  const all = allDeployments(until => JSON.parse(spawnSync(d.bin, ["api", `/v6/deployments?projectId=prj_new${until ? `&until=${until}` : ""}`],
    { encoding: "utf8", env: { ...process.env, ...d.env, STANDIN_UNDELETABLE: "1" } }).stdout.split("\n\n")[1]));
  assert.deepEqual(all.map(x => x.id), ["dpl_5", "dpl_4", "dpl_3", "dpl_2", "dpl_1"], "every page followed");
  assert.match(inventoryProblem(all, left), /4 other deployment\(s\)/);
  assert.match(inventoryProblem(all.slice(1), left), /recorded deployment is not among/);
  // A deploy that fails before giving its id: nothing can be recorded, and the message says to delete it by hand.
  const lost = await update({ STANDIN_DEPLOY_NO_ID: "1" });
  assert.match(lost.err, /No deployment id came back, so none is recorded and no update deletes one this left: delete any deployment other than dpl_5 .* by hand/);
  assert.deepEqual(JSON.parse(fs.readFileSync(d.state, "utf8")).pending_deployment, undefined);
});

test("--update: a failed promotion or production check rolls back to the previous deployment and checks it, a failed rollback is reported unverified, and the record never changes on a failure; without an agent an update changes nothing", async () => {
  const d = setup([]);
  const ready = await readiness(d);
  assert.equal((await d.start("up", ready)).status, 0);
  const [first, details] = [d.state, d.env.DEPLOY_OUT].map(file => fs.readFileSync(file, "utf8"));
  for (const [env, message] of [
    [{ STANDIN_PROMOTE_FAIL: "1" }, /The update failed: the promotion failed \(exit 1: Error: promotion failed\)\.\nRolled back and checked: production serves the previous deployment dpl_1 again\. The recorded settings are unchanged in .*; dpl_2 was deleted \(its decision records kept first\), so its own address no longer serves it\./],
    [{ STANDIN_PROMOTE_STALE: "1" }, /The update failed: not shown .*not yet in the decision records of dpl_3\)\.\nRolled back and checked[^]*dpl_3 was deleted/],
    [{ STANDIN_PROMOTE_STALE: "1", STANDIN_ROLLBACK_FAIL: "1" }, /The rollback to dpl_1 could NOT be verified \(the rollback failed \(exit 1: Error: rollback failed\)\): production may still serve dpl_4\.[^]*; dpl_4 is recorded as pending and the next update deletes it\./],
    // The rollback answers, but its check at production fails: the rollback isn't called checked, and nothing is deleted.
    [{ STANDIN_PROMOTE_STALE: "1", STANDIN_ROLLBACK_STALE: "1" }, /The rollback to dpl_1 could NOT be verified \(not shown .*not yet in the decision records of dpl_1\)\): production may still serve dpl_5\.[^]*; dpl_5 is recorded as pending and the next update deletes it\./]]) {
    const run = await d.start("update", { ...ready, ...env, DEPLOY_READY_MS: "1500", DNSID_SIGNATURE_MAX_AGE_SECONDS: "60" });
    assert.equal(run.status, 1, JSON.stringify(env));
    assert.match(run.err, message);
    assert.match(run.err, /The recorded settings are unchanged in /);
    const strip = ({ pending_deployment, replaced_deployments, ...rest }) => rest;
    assert.deepEqual([d.state, d.env.DEPLOY_OUT].map(file => strip(JSON.parse(fs.readFileSync(file, "utf8")))),
      [first, details].map(text => strip(JSON.parse(text))), "the record and the deployment details are the previous deployment's");
  }
  assert.deepEqual(d.calls().filter(c => c.startsWith("rollback ") || c.includes("-X DELETE")).map(c => c.split(" ").slice(0, 2).join(" ")), ["rollback dpl_1", "api /v13/deployments/dpl_2", "rollback dpl_1", "api /v13/deployments/dpl_3", "rollback dpl_1", "rollback dpl_1"], "the previous deployment is never deleted; a failed one only after a rollback shown to hold");

  // No agent: an update stops before anything is deployed, unless the unsigned checks alone are chosen.
  const noAgent = { ...ready, DNSID_AGENT_ID: undefined, DNSID_AGENT_KEY_FILE: undefined };
  const unsigned = d.run("update", noAgent);
  assert.equal(unsigned.status, 1);
  assert.match(unsigned.stderr, /promoted only after a request signed by a trusted agent is let through at the new deployment: set DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, or add --without-signed-check .*Nothing was changed\./);
  assert.equal(d.calls().filter(c => c.startsWith("deploy ")).length, 5);
  const chosen = await d.start("update --without-signed-check", noAgent);
  assert.equal(chosen.status, 0, chosen.err);
  assert.match(chosen.out, /WARNING: --without-signed-check[^]*Deleting the 3 deployment\(s\)[^]*deployed, not verified with a signed request/);
});

test("ADD-10: teardown and an update delete nothing unless the project read back matches the record (id, name, team, marker) and each deployment is its own; --dry-run lists what would go and changes nothing", async () => {
  const settings = { DNSID_TRUSTED_GOVERNANCE: "dnsid-sandbox.io" };
  const ready = await readiness(setup([]));
  // Each with the fields the refusal must name, and only those.
  for (const [what, project, record, fields] of [
    ["the recorded id changed (to the project's name)", OURS, { ...RECORD, project_id: "n" }, "id prj_new \\(recorded n\\)"],
    ["a stale record naming an unrelated project", { id: "prj_new", name: "unrelated", accountId: "team_x", createdAt: 0 }, RECORD, "name unrelated \\(recorded n\\), owner marker missing or changed"],
    ["the marker missing", { ...OURS, devCommand: undefined }, RECORD, "owner marker missing or changed"],
    ["the marker changed", { ...OURS, devCommand: ownerCommand("1e".repeat(16)) }, RECORD, "owner marker missing or changed"],
    ["another team", { ...OURS, accountId: "team_y" }, RECORD, "team team_y \\(recorded team_x\\)"],
    ["another name, the team and marker right", { ...OURS, name: "other" }, RECORD, "name other \\(recorded n\\)"]]) {
    const d = setup([project]);
    fs.mkdirSync(path.dirname(d.state), { recursive: true });
    fs.writeFileSync(d.state, JSON.stringify({ ...record, settings }));
    const saved = fs.readFileSync(d.state, "utf8");
    for (const args of ["down", "down --dry-run", "update --dry-run", "update"]) {
      const run = d.run(args, ready);
      assert.equal(run.status, 1, `${what}: ${args}`);
      assert.match(run.stderr, new RegExp(`: it doesn't match the record: ${fields}\\. It isn't proven ours, so nothing was deleted`), `${what}: ${args}`);
    }
    assert.deepEqual([d.projects(), fs.readFileSync(d.state, "utf8")], [[project.id], saved], what);
    assert.deepEqual(d.calls().filter(c => c.includes("DELETE") || c.startsWith("deploy ")), [], what);
  }

  // A deployment on the record that isn't the project's: the update deploys and deletes nothing.
  const d = setup([OURS]);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(d.state, JSON.stringify({ ...RECORD, settings, replaced_deployments: ["dpl_9"] }));
  const saved = fs.readFileSync(d.state, "utf8");
  const foreign = d.run("update", { ...ready, STANDIN_FOREIGN: "dpl_9" });
  assert.equal(foreign.status, 1);
  assert.match(foreign.stderr, /Recorded deployment\(s\) not proven n's \(dpl_9: it belongs to project prj_other, not prj_new\): nothing was deleted or changed/);
  // The dry runs: the same checks, what would go, and nothing changed.
  const dryDown = d.run("down --dry-run"), dryUpdate = d.run("update --dry-run", ready);
  assert.equal(dryDown.status, 0, dryDown.stderr);
  assert.match(dryDown.stdout, /Dry run, nothing changed: n matches the record \(id, name, team, owner marker\)\. Teardown would delete project n \(prj_new\) with all its deployments \(recorded: dpl_2, dpl_9\)/);
  assert.equal(dryUpdate.status, 0, dryUpdate.stderr);
  assert.match(dryUpdate.stdout, /Dry run, nothing changed: .*then delete dpl_9, dpl_2\./);
  // Through deploy.sh, the dry run installs nothing (an npm that would leave a mark stands in).
  fs.writeFileSync(path.join(d.dir, "npm"), `#!/bin/sh\ntouch ${path.join(d.dir, "installed")}\n`, { mode: 0o755 });
  assert.equal(d.run("deploy.sh --update --dry-run", { PATH: `${d.dir}:${process.env.PATH}` }).status, 0);
  assert.equal(fs.existsSync(path.join(d.dir, "installed")), false, "npm ci not run");
  assert.deepEqual([d.projects(), fs.readFileSync(d.state, "utf8")], [["prj_new"], saved]);
  assert.deepEqual(d.calls().filter(c => c.includes("DELETE") || c.includes("PATCH") || /^(deploy|promote|logs) /.test(c)), []);
});

test("ADD-10: a recorded id that answers 404 never discards the record: the project found by name and marker is reported, a missing one is forgotten only with --forget-missing", () => {
  // The id edited: the project is still there under its name, with the marker. Reported, nothing deleted, record kept.
  const d = setup([OURS]);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(d.state, JSON.stringify({ ...RECORD, project_id: "prj_edited" }));
  const saved = fs.readFileSync(d.state, "utf8");
  for (const args of ["down", "down --forget-missing", "down --dry-run"]) {
    const run = d.run(args);
    assert.equal(run.status, 1, args);
    assert.match(run.stderr, /Project prj_edited isn't there \(404\), but n is, in team team_x, as prj_new, with this deploy's marker: nothing was deleted and .* is kept\. If the recorded id is wrong, correct project_id .* to prj_new/, args);
  }
  // Found by name without the marker: not ours, kept.
  const other = setup([{ ...OURS, devCommand: undefined }]);
  fs.mkdirSync(path.dirname(other.state), { recursive: true });
  fs.writeFileSync(other.state, JSON.stringify({ ...RECORD, project_id: "prj_edited" }));
  assert.match(other.run("down --forget-missing").stderr, /isn't there \(404\), and n isn't proven ours \(it doesn't match the record: owner marker missing or changed\)/);
  assert.deepEqual([d.projects(), other.projects(), fs.readFileSync(d.state, "utf8")], [["prj_new"], ["prj_new"], saved]);
  assert.deepEqual([...d.calls(), ...other.calls()].filter(c => c.includes("DELETE")), []);

  // Gone by id and by name: said plainly; the record is kept unless --forget-missing, which the dry run names.
  const gone = setup([]);
  fs.mkdirSync(path.dirname(gone.state), { recursive: true });
  fs.writeFileSync(gone.state, saved);
  const kept = gone.run("down");
  assert.equal(kept.status, 1);
  assert.match(kept.stderr, /Project n isn't there by its recorded id \(prj_edited\) or its name in team team_x \(both 404\): it was deleted, or the record's ids are wrong\. Nothing was deleted and .* is kept\. If the project is gone, run this again with --forget-missing/);
  assert.match(gone.run("down --dry-run").stdout, /Dry run, nothing changed: with --forget-missing, teardown would remove .*deployment\.json; without it, it keeps them\./);
  assert.equal(fs.readFileSync(gone.state, "utf8"), saved);
  const forgotten = gone.run("down --forget-missing");
  assert.equal(forgotten.status, 0, forgotten.stderr);
  assert.match(forgotten.stdout, /--forget-missing: removing .*deployment\.json\./);
  assert.equal(fs.existsSync(gone.state), false);
});

test("--update: a Protection Bypass secret it made is removed when it ends, after a failure or a success, and one that was there is left; none to be had, nothing is promoted; a deployment no longer the project's at the end isn't deleted; a foreign Host let through fails the checks", async () => {
  const d = setup([]);
  const ready = await readiness(d);
  assert.equal((await d.start("up", ready)).status, 0);
  const bypass = path.join(d.dir, "bypass"), state = () => JSON.parse(fs.readFileSync(d.state, "utf8"));
  fs.writeFileSync(path.join(d.dir, "protected"), "");
  const promotedBefore = d.calls().filter(c => c.startsWith("promote ")).length;
  const none = await d.start("update", { ...ready, STANDIN_NO_BYPASS: "1" });
  assert.equal(none.status, 1);
  assert.match(none.err, /was not promoted: Vercel answered 401 .* \(Deployment Protection\), and no Protection Bypass for Automation secret could be read or made\./);
  assert.equal(d.calls().filter(c => c.startsWith("promote ")).length, promotedBefore, "nothing promoted");
  // Made, but the project can't be read back: not reported as none made, and kept in the state for the next update.
  const unread = await d.start("update", { ...ready, STANDIN_BYPASS_READ_FAIL: "1" });
  assert.equal(unread.status, 1);
  assert.match(unread.err, /secret this run added to \S+ could NOT be removed \(the project couldn't be read after it was asked for, so whether one was made is unknown\)/);
  assert.doesNotMatch(unread.out, /No Protection Bypass for Automation secret was made/);
  assert.deepEqual([fs.existsSync(bypass), state().bypass_created], [true, true]);
  const recovered = await d.start("update", ready);
  assert.equal(recovered.status, 0, recovered.err);
  assert.match(recovered.out, /Removed the Protection Bypass for Automation secret this run added/);
  assert.deepEqual([fs.existsSync(bypass), state().bypass_created], [false, undefined]);
  for (const [env, status] of [[{ STANDIN_OLD_ANSWERS: "1" }, 1], [{}, 0]]) {
    const run = await d.start("update", { ...ready, ...env });
    assert.equal(run.status, status, run.err);
    assert.match(run.out, /Adding a Protection Bypass for Automation secret[^]*Removed the Protection Bypass for Automation secret this run added/);
    assert.deepEqual([fs.existsSync(bypass), state().bypass_created], [false, undefined]);
  }
  fs.writeFileSync(bypass, "");
  const existing = await d.start("update", ready);
  assert.equal(existing.status, 0, existing.err);
  assert.doesNotMatch(existing.out, /Adding|Removed the Protection Bypass/);
  assert.deepEqual([fs.existsSync(bypass), d.calls().filter(c => c === "bypass revoked").length], [true, 3], "the secret that was there is left");

  // The replaced deployment read again just before its delete belongs to another project by then: kept and named.
  const served = state().deployment_id;
  const moved = await d.start("update", { ...ready, STANDIN_FOREIGN_AFTER_PROMOTE: served });
  assert.equal(moved.status, 1);
  assert.match(moved.out, new RegExp(`Not deleting ${served}: it belongs to project prj_other, not prj_new\\.`));
  assert.deepEqual([state().replaced_deployments, d.calls().filter(c => c.includes(`${served} `) && c.includes("-X DELETE"))], [[served], []]);

  // A middleware that let a request for another Host through: not promoted.
  fs.writeFileSync(path.join(d.dir, "foreign"), "");
  const foreign = await d.start("update", { ...ready, DEPLOY_READY_MS: "1500" });
  assert.equal(foreign.status, 1);
  assert.match(foreign.err, /was not promoted: .*with Host foreign-authority\.invalid, signed by agent\.dnsid-sandbox\.io for it, not let through \(last: 200 from Demo Bank\)/);
});

test("one deploy, update or teardown at a time; a lock left by a process that ended is taken over by one run only; teardown off a terminal needs --yes (or CI)", async () => {
  const d = setup([OURS]);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(d.state, JSON.stringify(RECORD));
  const lockDir = path.join(path.dirname(d.state), "lock"), owner = path.join(lockDir, "owner"), held = `${process.pid} ${os.hostname()} 0123\n`;
  fs.mkdirSync(lockDir);
  fs.writeFileSync(owner, held);
  for (const args of ["up", "update", "down"]) {
    const run = d.run(args);
    assert.equal(run.status, 1, args);
    assert.match(run.stderr, new RegExp(`Another deploy, update or teardown \\(process ${process.pid}\\) is using .*; nothing was changed`), args);
  }
  assert.deepEqual([d.calls(), fs.readFileSync(owner, "utf8")], [[], held], "no Vercel call, and the lock is still the other run's");

  const ended = `${spawnSync(process.execPath, ["-p", "process.pid"], { encoding: "utf8" }).stdout.trim()} ${os.hostname()} 4567\n`;
  fs.writeFileSync(owner, ended);
  const unconfirmed = d.run("down", { CI: "" });
  assert.equal(unconfirmed.status, 1);
  assert.match(unconfirmed.stdout, /Cleared .*lock, left by process \d+, which has ended\./);
  assert.match(unconfirmed.stderr, /Not run from a terminal: add --yes to delete project n \(prj_new\) .*Nothing was deleted\./);
  assert.deepEqual([d.projects(), fs.existsSync(d.state), fs.readdirSync(path.dirname(d.state))], [["prj_new"], true, ["deployment.json"]], "nothing deleted; the lock released, nothing left beside the state");

  // Several runs find the same ended process's lock and, paused, all try to take it over at once: exactly one does (and
  // deletes), the others are refused.
  fs.mkdirSync(lockDir);
  fs.writeFileSync(owner, ended);
  const runs = await Promise.all(Array.from({ length: 6 }, () => d.start("down", { STANDIN_LOGS_HANG: "1", DEPLOY_EXPORT_MS: "1500", DEPLOY_LOCK_PAUSE_MS: "1000" })));
  assert.equal(runs.filter(r => /Cleared .*lock/.test(r.out)).length, 1, runs.map(r => r.out + r.err).join("\n"));
  assert.equal(runs.filter(r => r.status === 0).length, 1);
  for (const r of runs.filter(r => r.status !== 0)) assert.match(r.err, /(took over|took|is taking over|is using|is being taken or released) .*nothing was changed/);
  assert.equal(d.calls().filter(c => c.includes("-X DELETE")).length, 1, "one delete");
  assert.deepEqual(d.projects(), []);
});

test("a run that read an ended process's lock before another took it over is refused and never moves the newer lock; a third run is refused too", async () => {
  const d = setup([OURS]);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(d.state, JSON.stringify(RECORD));
  const stateDir = path.dirname(d.state), lockDir = path.join(stateDir, "lock"), owner = path.join(lockDir, "owner");
  const ended = `${spawnSync(process.execPath, ["-p", "process.pid"], { encoding: "utf8" }).stdout.trim()} ${os.hostname()} 89ab\n`;
  fs.mkdirSync(lockDir);
  fs.writeFileSync(owner, ended);
  // The first reads the ended lock, then pauses; the second takes it over meanwhile and keeps running (its log reads hang).
  const first = d.start("down", { DEPLOY_LOCK_PAUSE_MS: "4000" });
  await sleep(2000);
  const second = d.start("down", { STANDIN_LOGS_HANG: "1", DEPLOY_EXPORT_MS: "6000" });
  const read = () => { try { return fs.readFileSync(owner, "utf8"); } catch { return undefined; } };
  while (!read() || read() === ended) await sleep(50);
  const holder = read(), moved = [];
  const watcher = fs.watch(stateDir, (event, name) => { if (name === "lock") moved.push(event); });
  const delayed = await first;
  const third = await d.start("down");
  watcher.close();
  assert.equal(delayed.status, 1);
  assert.match(delayed.err, /took over .*lock at the same moment; nothing was changed/);
  assert.equal(third.status, 1);
  assert.match(third.err, /Another deploy, update or teardown \(process \d+\) is using .*; nothing was changed/);
  assert.deepEqual([moved, read()], [[], holder], "the second run's lock was never moved");
  assert.equal((await second).status, 0);
  assert.deepEqual([d.projects(), fs.readdirSync(stateDir)], [[], []], "one teardown; no claim left beside the state");
});

test("teardown keeps the records of every recorded deployment, retrying while the logs aren't there; refused with --require-logs, it names what is still deployed; a deploy.json of another project is not used", () => {
  const d = setup([OURS]);
  fs.mkdirSync(path.dirname(d.state), { recursive: true });
  fs.writeFileSync(d.state, JSON.stringify({ ...RECORD, pending_deployment: "dpl_3", replaced_deployments: ["dpl_1"] }));
  fs.writeFileSync(d.env.DEPLOY_OUT, JSON.stringify({ project_id: "prj_old", deployment_id: "dpl_9", team_id: "team_x" }));
  const reads = () => d.calls().filter(c => c.startsWith("logs "));
  const refused = d.run("down --require-logs", { STANDIN_LOGS_FAIL: "99", DEPLOY_EXPORT_MS: "1500" });
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /couldn't all be kept within 1\.5 s \(dpl_2: vercel logs exit 1: Error: no logs yet; dpl_3: .*\); nothing was deleted, as --require-logs asks\. Still deployed: project n \(prj_new\) with dpl_2, dpl_3, dpl_1, serving https:\/\/n\.vercel\.app\. To delete it all, these logs with it: scripts\/teardown\.sh$/m);
  assert.ok(reads().length >= 6, "read again within the time given");
  assert.match(d.run("down --require-logs", { STANDIN_LOG_ENTRIES: "10000" }).stderr, /dpl_2: the 10000-entry limit was reached, so the export is incomplete;[^]*nothing was deleted/);
  assert.deepEqual(d.projects(), ["prj_new"]);

  const down = d.run("down", { STANDIN_LOGS_FAIL: String(reads().length + 3), DEPLOY_EXPORT_MS: "3000" });
  assert.equal(down.status, 0, down.stderr);
  assert.match(down.stdout, /deploy\.json isn't of n \(an earlier deployment's, or unreadable\): it is left as it is and not used\.\n[^]*Kept 3 decision records of 3 deployment\(s\) in .*decisions-.*\.jsonl\.\n.*Deleting/);
  assert.deepEqual(reads().slice(-3).map(c => c.match(/--deployment (\S+)/)[1]), ["dpl_2", "dpl_3", "dpl_1"]);
  assert.deepEqual(d.projects(), []);
  assert.equal(JSON.parse(fs.readFileSync(d.env.DEPLOY_OUT, "utf8")).project_id, "prj_old", "another project's deploy.json is still there, unchanged");
});

test("--update keeps the decision records of the deployment it replaces in a file before it deletes it, and says so when it can't", async () => {
  const d = setup([]);
  const ready = await readiness(d);
  const up = await d.start("up", ready);
  assert.equal(up.status, 0, up.err);
  const keptFiles = () => fs.readdirSync(path.dirname(d.state)).filter(name => name.startsWith("decisions-"));

  const update = await d.start("update", { ...ready, DNSID_SIGNATURE_MAX_AGE_SECONDS: "60", STANDIN_REPLACED_RECORDS: "2" });
  assert.equal(update.status, 0, update.err);
  // Its own records: the two of its logs and the answers of its checks, at its own address and at production.
  const own = fs.readFileSync(ready.STANDIN_SERVED, "utf8").trim().split("\n").map(line => JSON.parse(line)).filter(r => r.dpl === "dpl_1").map(r => r.id);
  assert.equal(own.length, 8, "four answers at its own address, four at production");
  assert.match(update.out, new RegExp(`Kept ${2 + own.length} decision records of the 1 deployment\\(s\\) this update replaced in .*decisions-.*\\.jsonl\\.\\n.*Deleting the 1 deployment\\(s\\) this update replaced`));
  assert.equal(keptFiles().length, 1);
  assert.deepEqual(fs.readFileSync(path.join(path.dirname(d.state), keptFiles()[0]), "utf8").trim().split("\n").map(line => JSON.parse(line).requestId), ["old1", "old2", ...own]);
  const calls = d.calls();
  const read = calls.findIndex(c => c.startsWith("logs ") && c.includes("--deployment dpl_1 ")), deleted = calls.findIndex(c => c.startsWith("api /v13/deployments/dpl_1 ") && c.includes("-X DELETE"));
  assert.ok(read !== -1 && read < deleted, "the replaced deployment's logs are read before it is deleted");

  // No record of the replaced deployment in the logs, though it answered readiness with one: named, and the delete goes ahead.
  const lost = await d.start("update", { ...ready, DNSID_SIGNATURE_MAX_AGE_SECONDS: "120", DEPLOY_EXPORT_MS: "400", STANDIN_REPLACED_LOST: "1" });
  assert.equal(lost.status, 0, lost.err);
  assert.match(lost.out, /The decision records of the 1 deployment\(s\) this update replaced were NOT all kept within 0\.4 s \(dpl_2: no decision record since .*\): those not kept are deleted with them\.\n.*Deleting the 1 deployment\(s\) this update replaced/);
  assert.equal(keptFiles().length, 1, "no file for records that weren't read");
  assert.deepEqual(JSON.parse(fs.readFileSync(d.state, "utf8")).replaced_deployments, [], "the replaced deployment is deleted all the same");
});

test("teardown removes the deployment details with the project and says the address may still answer; the live test then finds no deployment and sends nothing", async () => {
  const d = setup([]);
  const up = await d.start("up", await readiness(d));
  assert.equal(up.status, 0, up.err);
  assert.equal(JSON.parse(fs.readFileSync(d.env.DEPLOY_OUT, "utf8")).project_id, "prj_new");
  const down = d.run("down");
  assert.equal(down.status, 0, down.stderr);
  assert.match(down.stdout, /Removed project \S+ \(prj_new\) with all its deployments, environment variables and logs\.\n.*https:\/\/dnsid-vercel-0123456789abcdef\.vercel\.app may still answer for a short while, until Vercel stops serving the deleted project: send it no more signed requests\.\n.*Removed .*deploy\.json: the deployment it described is gone\.\n$/);
  assert.deepEqual([fs.existsSync(d.env.DEPLOY_OUT), fs.existsSync(d.state)], [false, false], "neither record of the deployment is left");
  assert.match(d.run("down").stdout, /Nothing to remove/);
  const live = spawnSync(TEST_LIVE_SH, [], { encoding: "utf8", env: { ...process.env, DEPLOY_OUT: d.env.DEPLOY_OUT, DNSID_AGENT_ID: "agent.dnsid-edge-fixture.net", DNSID_AGENT_KEY_FILE: d.bin } });
  assert.equal(live.status, 2, live.stderr);
  assert.match(live.stderr, /^No deployment found at .*deploy\.json \(scripts\/teardown\.sh removes it with the project\): run scripts\/deploy\.sh first\. No request was sent\.\n$/);
});

test("teardown ends with the project deleted when the records can't be kept (logs unreadable, empty, a read that never ends), within its export time; --require-logs keeps it", () => {
  for (const [env, cause, args] of [[{ STANDIN_LOGS_FAIL: "99" }, /dpl_2: vercel logs exit 1: Error: no logs yet/], [{ STANDIN_LOG_ENTRIES: "0" }, /dpl_2: no decision record since/], [{ STANDIN_LOGS_HANG: "1" }, /dpl_2: vercel logs exit 1: stopped after \d+ ms/]].flatMap(c => [[...c, "down"], [...c, "down --require-logs"]])) {
    const d = setup([OURS]), kept = args.endsWith("--require-logs");
    fs.mkdirSync(path.dirname(d.state), { recursive: true }); fs.writeFileSync(d.state, JSON.stringify(RECORD));
    const started = Date.now(), run = d.run(args, { ...env, DEPLOY_EXPORT_MS: "1500" });
    assert.ok(Date.now() - started < 6000, `${args}: ${Date.now() - started} ms`);
    assert.equal(run.status, kept ? 1 : 0, run.stderr); assert.match(run.stdout + run.stderr, cause);
    assert.match(run.stdout + run.stderr, kept ? /within 1\.5 s .*nothing was deleted, as --require-logs asks/ : /were NOT all kept within 1\.5 s [^]*Removed project n \(prj_new\)/);
    assert.deepEqual([fs.existsSync(d.state), d.projects().length], kept ? [true, 1] : [false, 0], `${args}: kept only with --require-logs`);
  }
});

test("a first deploy: each request and body read has a deadline, so an address that never answers is reported not ready in time and left for teardown; Deployment Protection is named; with no agent it completes, not verified with a signed request", async () => {
  const d = setup([]);
  const stalled = http.createServer(() => {}), guard = http.createServer((q, res) => res.writeHead(401).end());
  for (const server of [stalled, guard]) { await new Promise(resolve => server.listen(0, "127.0.0.1", resolve)); after(() => server.close()); }
  const started = Date.now();
  const up = await d.start("up", { DEPLOY_READY_ORIGIN: `http://127.0.0.1:${stalled.address().port}`, DEPLOY_READY_MS: "1500" });
  assert.equal(up.status, 1, up.err);
  assert.match(up.err, /The new deployment dpl_1 was not promoted: not shown within 0\.025 minutes at http:\/\/127\.0\.0\.1:\d+: an unsigned GET \/api\/accounts refused 403 SIGNATURE_INVALID \(last: no answer\)[^]*\nThe production address was never given to it\. dpl_1 was deleted \(its decision records kept first\), so its own address no longer serves it\. Run scripts\/teardown\.sh to remove the project\.$/m);
  assert.deepEqual(d.calls().filter(c => /^(deploy|promote) /.test(c)).map(c => c.split(" ").filter(x => ["deploy", "promote", "--prod", "--skip-domain"].includes(x)).join(" ")), ["deploy --prod --skip-domain"], "made without the production address, and never promoted");
  assert.ok(Date.now() - started < 15000, `${Date.now() - started} ms`);
  stalled.closeAllConnections();
  assert.equal(d.run("down").status, 0);
  // Passed at its own address, then the production address answered 401 before the middleware.
  const ready = await readiness(d);
  const blocked = await d.start("up", { ...ready, DEPLOY_READY_ORIGIN: `http://127.0.0.1:${guard.address().port}` });
  assert.match(blocked.err, /Not ready at the production address: Vercel answered 401 .* before the middleware \(Deployment Protection\)\. The team's Deployment Protection covers production domains[^]*Nothing served production before it, so there is nothing to roll back to\. Run scripts\/teardown\.sh\./);
  assert.equal(d.run("down").status, 0);
  // Its own address behind Deployment Protection: reached with the bypass secret it makes and removes, then promoted.
  fs.writeFileSync(path.join(d.dir, "protected"), "");
  const unsigned = await d.start("up", { ...ready, DNSID_AGENT_ID: undefined, DNSID_AGENT_KEY_FILE: undefined });
  assert.equal(unsigned.status, 0, unsigned.err);
  assert.match(unsigned.out, /Its own address is behind Deployment Protection \(Vercel answered 401 at http:\/\/127\.0\.0\.1:\d+ without the bypass secret\)\.\n[^]*Adding a Protection Bypass for Automation secret[^]*Promoting dpl_\d to production[^]*promoted only after the same checks passed at its own address \(behind Deployment Protection, reached with the bypass secret\): an unsigned GET \/api\/accounts and a path with no route are refused 403 by the middleware, in the new deployment's own decision records, and a request with another Host isn't let through; deployed, not verified with a signed request[^]*Removed the Protection Bypass for Automation secret/);
  assert.equal(JSON.parse(fs.readFileSync(d.env.DEPLOY_OUT, "utf8")).deployment_url_protected, true);
  const calls = d.calls(), last = calls.findLastIndex(c => c.startsWith("deploy ")), id = `dpl_${calls.filter(c => c.startsWith("deploy ")).length}`;
  assert.match(calls[last], / --prod --skip-domain /, "made without the production address");
  assert.ok(calls.findIndex((c, i) => i > last && c.startsWith("logs ") && c.includes(`--deployment ${id} `)) < calls.indexOf(`promote ${id} --yes --timeout 3m --scope team_x`), "promoted only after its own records were read at its own address");
  assert.deepEqual(calls.filter(c => c.startsWith("rollback ")), [], "a first deploy is never rolled back");
});
