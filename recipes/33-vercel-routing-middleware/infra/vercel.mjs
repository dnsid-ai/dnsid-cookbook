// Deploys the integration to a new Vercel project, and deletes it again, with
// the Vercel CLI pinned in package.json and the reader's own login.
//
//   node infra/vercel.mjs check  (scripts/deploy.sh, before anything else)
//   node infra/vercel.mjs up     (scripts/deploy.sh: a production deployment made without the production address,
//                                checked at its own address, then promoted and checked again at the production address;
//                                one that fails at its own address is deleted and never gets the production address)
//   node infra/vercel.mjs check --update [--remove <setting>]…  (what an update would change; no Vercel call)
//   node infra/vercel.mjs update [--remove <setting>]… [--dry-run] [--without-signed-check]  (scripts/deploy.sh
//                                --update: the recorded settings, changed only by those set now and those removed; a
//                                new deployment of the same project, not given the production address until it passes
//                                its checks at its own address, then promoted, checked again, and rolled back if that
//                                fails; a new deployment that fails at its own address, or after a rollback shown to
//                                hold, is deleted; the decision records of each deployment deleted are kept in a file
//                                before it is)
//   node infra/vercel.mjs down [--require-logs|--discard-logs] [--dry-run] [--yes] [--forget-missing]  (scripts/teardown.sh:
//                                exports the decision records of every deployment recorded first, retrying for 2
//                                minutes, then deletes the project, saying which records weren't kept; --require-logs
//                                deletes nothing if any weren't, --discard-logs doesn't read them; then removes the
//                                state file and the deployment details, $DEPLOY_OUT, when they are of that project. A
//                                project found neither by its id nor by its name keeps the record unless --forget-missing)
//   node infra/vercel.mjs logs [<ISO time>]  (the decision records since then, default an hour ago; read-only)
//
// State is one file, $STATE_DIR/deployment.json, written before anything is
// created. Before a delete the project is read back and must match the record
// (id, name, team, owner marker), and each deployment must be that project's
// (infra/ownership.mjs); --dry-run makes the same checks and lists what would
// be deleted. Never a project by name. $STATE_DIR/lock lets one deploy, update
// or teardown run at a time. VERCEL_BIN replaces the CLI (the driver tests use
// a stand-in); DEPLOY_READY_ORIGIN and DEPLOY_STAGED_ORIGIN replace the
// production address and a new deployment's own, DEPLOY_READY_MS the checks' 5
// minutes (the tests' local servers), DEPLOY_EXPORT_MS teardown's 2 minutes of
// export, DEPLOY_LOCK_PAUSE_MS a pause before a stale lock is taken over (the
// tests' concurrent runs). DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, when set, add a signed
// request to the checks.

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";

import { ENV_SETTINGS } from "../src/config.mjs";
import { ROUTES } from "../src/routes.mjs";
import { decisionRecords, recordsFor } from "../scripts/lib/decisions.mjs";
import { createOutcome, deploymentProblem, lookupOutcome, ownerCommand, projectProblem } from "./ownership.mjs";
import { dnssecNotice, effectiveSettings, unsetVariables } from "./settings.mjs";
import { uploadHash } from "./upload.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");
const { STATE_DIR = path.join(ROOT, ".deploy"), DEPLOY_OUT, DEPLOY_STOP_AFTER, DEPLOY_STARTED_MS, VERCEL_BIN, DEPLOY_READY_ORIGIN, DEPLOY_STAGED_ORIGIN, DEPLOY_READY_MS = "300000", DEPLOY_EXPORT_MS = "120000", DEPLOY_LOCK_PAUSE_MS } = process.env;
const VERCEL = VERCEL_BIN ?? path.join(ROOT, "node_modules/.bin/vercel");
const STATE = path.join(STATE_DIR, "deployment.json");

const PROTECTED_PATH = "/api/accounts";
const RESTRICTED_PATH = "/api/internal";
const NO_ROUTE_PATH = "/no-such-route";
// An authority no deployment serves (a reserved name): a request naming it must never reach Demo Bank.
const FOREIGN_HOST = "foreign-authority.invalid";
// Path variants tried by the live bypass tests (deny-bypass-path-variants and deny-bypass-restricted-signed).
const PATH_VARIANTS = ["/API/accounts", "/api/Accounts", "/api/%61ccounts", "/api//accounts", "/api/accounts/", "/api/./accounts", "/api/x/../accounts", "/api/accounts%2f", "/api/accounts.js"];
const RESTRICTED_VARIANTS = ["/api/Internal", "/API/internal", "/api/%69nternal", "/api/internal%2f", "/api/internal/", "/api//internal", "/api/./internal", "/api/accounts/../internal", "/api/internal;x", "/api/internal%00"];
const INTERNAL_HEADERS = ["x-middleware-subrequest", "x-middleware-override-headers", "x-middleware-request-x-dnsid-verified-domain", "x-middleware-next"];

const say = message => console.log(`[vercel] ${message}`);
const fail = message => { console.error(`[vercel] ${message}`); process.exit(1); };
function readState() {
  if (!fs.existsSync(STATE)) return undefined;
  try { return JSON.parse(fs.readFileSync(STATE, "utf8")); } catch (error) { fail(`${STATE} can't be read (${error.message}); nothing was changed.`); }
}
// Replaced whole (write, then rename), so an interruption leaves the old record or the new one, never half of one.
const writeJson = (file, value) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(`${file}.new`, `${JSON.stringify(value, null, 2)}\n`); fs.renameSync(`${file}.new`, file); };
const writeState = state => writeJson(STATE, state);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * One deploy, update or teardown at a time per state folder: $STATE_DIR/lock/, a folder made whole (written aside,
 * then renamed into place, so it is never seen half made) holding `owner` (process, host and a random tag), and moved
 * aside when that process exits. A second run is refused. A lock whose process has ended on this host is taken over
 * only by the run that makes the folder lock.stale-<its tag> (only one can), and only while the lock still holds that
 * tag: a run that read it before another took it over is refused and never moves the newer lock. One from another
 * host can't be judged, so it is named, to be deleted by hand once nothing is running.
 */
let beforeUnlock = () => {};
function lock() {
  const dir = path.join(STATE_DIR, "lock"), tag = randomBytes(8).toString("hex"), mine = `${process.pid} ${os.hostname()} ${tag}`;
  const owner = folder => { try { return fs.readFileSync(path.join(folder, "owner"), "utf8").trim(); } catch { return undefined; } };
  const remove = folder => { try { fs.rmSync(path.join(folder, "owner")); fs.rmdirSync(folder); } catch { /* gone already */ } };
  const take = () => {
    const aside = path.join(STATE_DIR, `lock.${tag}`);
    fs.mkdirSync(aside, { recursive: true });
    fs.writeFileSync(path.join(aside, "owner"), `${mine}\n`);
    try { fs.renameSync(aside, dir); return true; } catch (error) { remove(aside); if (!["EEXIST", "ENOTEMPTY"].includes(error.code)) throw error; return false; }
  };
  fs.mkdirSync(STATE_DIR, { recursive: true });
  if (!take()) {
    const held = owner(dir), [pid, host, theirs] = (held ?? "").split(" ");
    const alive = (() => { try { return process.kill(Number(pid), 0); } catch (error) { return error.code === "EPERM"; } })();
    if (!held || !theirs) fail(`${dir} is being taken or released by another deploy, update or teardown; nothing was changed. Run this again in a moment.`);
    if (host !== os.hostname()) fail(`${dir} says a deploy, update or teardown is running on ${host} (process ${pid}); nothing was changed. If none is, delete ${dir} and run this again.`);
    if (Number(pid) > 0 && alive) fail(`Another deploy, update or teardown (process ${pid}) is using ${STATE_DIR}; nothing was changed. Run this again when it has finished.`);
    const claim = path.join(STATE_DIR, `lock.stale-${theirs}`), old = path.join(claim, "lock");
    if (DEPLOY_LOCK_PAUSE_MS) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(DEPLOY_LOCK_PAUSE_MS)); // the tests' concurrent takers
    try { fs.mkdirSync(claim); } catch { fail(`Another deploy, update or teardown is taking over ${dir}; nothing was changed. (If none is running, delete ${claim} and run this again.)`); }
    // Only this run can move a lock holding that tag now; one that holds another was taken over meanwhile and is left.
    if (owner(dir) !== held) { fs.rmdirSync(claim); fail(`Another deploy, update or teardown took over ${dir} at the same moment; nothing was changed.`); }
    fs.renameSync(dir, old);
    remove(old);
    say(`Cleared ${dir}, left by process ${pid}, which has ended.`);
    const taken = take();
    fs.rmdirSync(claim);
    if (!taken) fail(`Another deploy, update or teardown took ${dir} at the same moment; nothing was changed.`);
  }
  process.on("exit", () => {
    beforeUnlock();
    const done = path.join(STATE_DIR, `lock.${tag}`);
    if (owner(dir) === mine) { try { fs.renameSync(dir, done); remove(done); } catch { /* gone already */ } }
  });
}

function vercel(args, scope, timeout = 600000, input = undefined) {
  const result = spawnSync(VERCEL, [...args, ...(scope ? ["--scope", scope] : []), "--non-interactive", "--no-color"], {
    cwd: ROOT, encoding: "utf8", timeout, maxBuffer: 64 * 1024 * 1024, input
  });
  const stopped = result.error ? `\n${result.error.code === "ETIMEDOUT" ? `stopped after ${timeout} ms` : result.error.message}` : "";
  return { code: result.status ?? 1, out: result.stdout ?? "", err: (result.stderr ?? "") + stopped };
}

/**
 * A REST call through the logged-in CLI: { status (0 if unknown), date, body }. CLI 65.16.0 prints
 * "HTTP 200 OK", the headers and the body on stdout for a 2xx; for any other answer only
 * "Error: <message> (<status>)" on stderr (no headers, so no date).
 */
function api(endpoint, scope, { method = "GET", fields = {}, body: input } = {}) {
  const args = ["api", endpoint, "-i", "--raw", "-X", method, ...Object.entries(fields).flatMap(([k, v]) => ["-f", `${k}=${v}`]), ...(input ? ["--input", "-"] : [])];
  if (method === "DELETE") args.push("--dangerously-skip-permissions");
  const { out, err } = vercel(args, scope, undefined, input);
  const status = Number(out.match(/^HTTP(?:\/[\d.]+)?\s+(\d{3})\b/m)?.[1] ?? err.match(/^Error: .*\((\d{3})\)\s*$/m)?.[1] ?? 0);
  const date = out.match(/^date:\s*(.+?)\s*$/im)?.[1];
  let body;
  try { body = JSON.parse(out.slice(out.indexOf("{"), out.lastIndexOf("}") + 1)); } catch { body = undefined; }
  return { status, date, body };
}

function findDeployment(value) {
  if (!value || typeof value !== "object") return undefined;
  if (typeof value.id === "string" && value.id.startsWith("dpl_")) return value;
  for (const child of Object.values(value)) {
    const found = findDeployment(child);
    if (found) return found;
  }
  return undefined;
}

function team() {
  const { code, out } = vercel(["whoami", "--json"]);
  let who;
  try { who = JSON.parse(out); } catch { who = undefined; }
  if (code !== 0 || !who || who.loggedIn === false) fail("Not logged in to Vercel. Run: npx --yes vercel@65.16.0 login");
  if (!who.team?.id) fail("The Vercel login has no active team. Choose one with: npx --yes vercel@65.16.0 switch");
  return who.team;
}

/**
 * The middleware's settings as the deployment will get them, validated as the middleware will (exits if invalid or
 * if a DNSID_ variable isn't one the recipe knows); `check` prints each with its value and whether it is the default.
 */
const given = () => Object.fromEntries(ENV_SETTINGS.filter(name => process.env[name]?.trim()).map(name => [name, process.env[name].trim()]));
const effective = env => {
  try { return effectiveSettings(env); } catch (error) { fail(`Invalid configuration: ${error.message.replace(/\.$/, "")}. Nothing was ${STATE_CHANGE}.`); }
};
let STATE_CHANGE = "created";

// Demo Bank's routes: only a deployment of these alone gets deploy.sh's default trust list.
const DEMO_BANK_ROUTES = ["accounts", "account", "internal"];

// Whether the trust list is deploy.sh's default (recorded as default_trust, kept by an update that doesn't set it).
let defaultTrust = Boolean(process.env.DEPLOY_DEFAULT_TRUST);
function ownRoutesNeedTrust() {
  const own = ROUTES.map(route => route.name).filter(name => !DEMO_BANK_ROUTES.includes(name));
  if (defaultTrust && own.length) fail(`src/routes.mjs has routes of your own (${own.join(", ")}), and DNSID_TRUSTED_GOVERNANCE isn't set${STATE_CHANGE === "changed" ? " now (the recorded list is scripts/deploy.sh's default)" : ""}: an API of your own gets no default trust list. Set it to the governance IDs that may call those routes; nothing was ${STATE_CHANGE}.`);
}

function settings({ show = false } = {}) {
  const env = given();
  ownRoutesNeedTrust();
  const lines = effective(process.env);
  // deploy.sh sets the sandbox organization when no trust list was given (and says so).
  if (process.env.DEPLOY_DEFAULT_TRUST) lines[0] = lines[0].replace("(set)", "(default of scripts/deploy.sh)");
  if (show) for (const line of ["Settings for the deployment:", ...lines.map(line => `  ${line}`), "Configuration valid."]) say(line);
  if (show) warnings(process.env);
  return env;
}

/** What the deployment will refuse or leave out, though the settings are valid: a DNSSEC mode, the code's own variables. */
function warnings(env) {
  const notice = dnssecNotice(env);
  if (notice) say(`WARNING: ${notice}`);
  const unset = unsetVariables(ROOT);
  if (unset.length) say(`WARNING: the uploaded code reads ${unset.join(", ")}, which this deployment won't set: it gets only the DNSID_ settings (this recipe supports no secret).`);
}

async function up() {
  const startedMs = Number(DEPLOY_STARTED_MS) || Date.now();
  const env = settings();
  lock();
  const agent = await agentSigner();
  // Any record, even of a create that was interrupted before its id came back, is the only way teardown finds that project.
  const recorded = readState();
  if (recorded) fail(`A deployment is already recorded in ${STATE} (${recorded.name}, ${recorded.phase}): run scripts/deploy.sh --update to change its settings in place, or scripts/teardown.sh first.`);
  const { id: scope, slug, plan } = team();
  say(`Team: ${slug} (${scope}, plan ${plan ?? "unknown"}). Everything is created in this team.`);

  let state;
  for (let attempt = 1; !state?.project_id; attempt++) {
    if (attempt > 3) fail("Couldn't create a project with a new name three times; nothing of ours was left behind.");
    const name = `dnsid-vercel-${randomBytes(8).toString("hex")}`;
    // Vercel's clock (a 404 carries no date), read before the name is found free.
    const clock = api("/v2/user", scope);
    if (!clock.date) fail(`Couldn't read the time from Vercel (answer ${clock.status}); nothing was created.`);
    const before = api(`/v9/projects/${name}`, scope);
    if (before.status !== 404) fail(`Couldn't confirm the name ${name} is free (answer ${before.status}); nothing was created.`);
    state = { name, team_id: scope, team_slug: slug, started_at: clock.date, owner_marker: randomBytes(16).toString("hex"), phase: "creating", ...(defaultTrust ? { default_trust: true } : {}) };
    writeState(state);

    const outcome = createOutcome(api("/v11/projects", scope, { method: "POST", fields: { name, devCommand: ownerCommand(state.owner_marker) } }));
    if (outcome.kind === "taken") { say(`${name} was taken (409); it is someone else's. Trying a new name.`); state = undefined; fs.rmSync(STATE); continue; }
    let id = outcome.id;
    if (outcome.kind === "ambiguous") {
      const found = lookupOutcome(api(`/v9/projects/${name}`, scope), state.started_at, state.owner_marker);
      if (found.kind !== "ours" && found.kind !== "none") fail(`The create answer for ${name} was unclear and the lookup says ${found.kind}${found.kind === "not-ours" ? " (no marker of this deploy on it, so it is neither adopted nor deleted)" : ""}: run scripts/teardown.sh, which says what is left and what to do.`);
      id = found.id;
    }
    if (id) state = { ...state, project_id: id, phase: "created" };
    else { say(`Nothing was created for ${name}. Trying a new name.`); state = undefined; fs.rmSync(STATE); continue; }
    writeState(state);
  }
  say(`Created project ${state.name} (${state.project_id}).`);
  if (DEPLOY_STOP_AFTER === "create") { say("Stopping after create (DEPLOY_STOP_AFTER)."); return; }
  await deployAndCheck(state, env, startedMs, agent);
}

/**
 * --update's settings: the recorded ones, each changed only by a value set now or removed by `--remove <setting>`
 * (back to its default), validated whole. Printed before anything is applied, each as kept, changed or removed.
 */
function updatedSettings(state, args) {
  STATE_CHANGE = "changed";
  const removals = args.flatMap((arg, i) => arg === "--remove" ? [args[i + 1]] : []);
  if (args.some((arg, i) => arg !== "--remove" && args[i - 1] !== "--remove")) fail("usage: vercel.mjs update [--remove <setting>]… [--dry-run] [--without-signed-check]");
  if (!state?.project_id) fail(`No project is recorded in ${STATE}${state ? ` (${state.name}, ${state.phase})` : ""}: there is nothing to update. Run scripts/deploy.sh without --update${state ? " after scripts/teardown.sh" : ""}.`);
  const recorded = state.settings;
  if (!recorded || typeof recorded !== "object") fail(`${STATE} records no settings (${state.name}, ${state.phase}), so an update can't keep them; nothing was changed. Run scripts/teardown.sh, then scripts/deploy.sh.`);
  const now = given();
  for (const name of removals) {
    if (!(name in recorded)) fail(`--remove ${name}: ${ENV_SETTINGS.includes(name) ? "it isn't in the recorded settings" : "not a setting"}; nothing was changed.`);
    if (name in now) fail(`${name} is both set and removed; nothing was changed.`);
  }
  const env = Object.fromEntries(Object.entries({ ...recorded, ...now }).filter(([name]) => !removals.includes(name)));
  defaultTrust = Boolean(state.default_trust) && !("DNSID_TRUSTED_GOVERNANCE" in now) && !removals.includes("DNSID_TRUSTED_GOVERNANCE");
  ownRoutesNeedTrust();
  const others = Object.fromEntries(Object.entries(process.env).filter(([name]) => !ENV_SETTINGS.includes(name)));
  const values = Object.fromEntries(effective({ ...others, ...env }).map(line => line.match(/^(\w+)=(.*) \(/).slice(1)));
  say(`Settings for the update of ${state.name} (the recorded ones, changed only by what is set now or removed):`);
  for (const name of ENV_SETTINGS) {
    const [old, next] = [recorded[name], env[name]];
    say(`  ${name}: ${old === next ? `${values[name]} (${old === undefined ? "default" : "kept"})`
      : next === undefined ? `removed (was ${old}; now the default, ${values[name]})` : `changed (${old ?? "the default"} to ${next})`}`);
  }
  say("Configuration valid.");
  warnings(env);
  return env;
}

/** The agent the checks sign with (DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE), or undefined when neither is set. */
async function agentSigner() {
  const id = process.env.DNSID_AGENT_ID?.trim(), file = process.env.DNSID_AGENT_KEY_FILE?.trim();
  if (!id && !file) return undefined;
  if (!id || !file) fail(`Set both DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE for the signed check, or neither; nothing was ${STATE_CHANGE}.`);
  const { keyFileSigner } = await import("../scripts/lib/sign.mjs");
  const signer = await keyFileSigner(file).catch(error => fail(`DNSID_AGENT_KEY_FILE isn't a private key the signer can use (${error.message}); nothing was ${STATE_CHANGE}.`));
  return { id, headers: async url => {
    const signed = await signer.sign(new Request(url), { claimedDomain: id });
    return { "signature-input": signed.headers.get("signature-input"), signature: signed.headers.get("signature") };
  } };
}

/**
 * Fails, deleting and changing nothing, unless the recorded project is read back matching the record and each
 * deployment in `ids` is that project's (infra/ownership.mjs).
 */
function proveOwnership(state, ids) {
  const problem = projectProblem(api(`/v9/projects/${state.project_id}`, state.team_id), state);
  if (problem) fail(`${state.name} (${state.project_id}): ${problem}. It isn't proven ours, so nothing was deleted or changed and ${STATE} is kept.`);
  const foreign = ids.flatMap(id => { const p = deploymentProblem(api(`/v13/deployments/${id}`, state.team_id), state); return p ? [`${id}: ${p}`] : []; });
  if (foreign.length) fail(`Recorded deployment(s) not proven ${state.name}'s (${foreign.join("; ")}): nothing was deleted or changed and ${STATE} is kept.`);
}

async function update(args) {
  const startedMs = Number(DEPLOY_STARTED_MS) || Date.now();
  const dry = args.includes("--dry-run"), unsignedOnly = args.includes("--without-signed-check");
  if (!dry) lock();
  const state = readState();
  const env = updatedSettings(state, args.filter(arg => arg !== "--dry-run" && arg !== "--without-signed-check"));
  const { id: scope } = team();
  if (scope !== state.team_id) fail(`The Vercel login's active team isn't the one ${state.name} was created in: switch to it (npx --yes vercel@65.16.0 switch), then run this again.`);
  const stale = [...new Set([...(state.replaced_deployments ?? []), state.pending_deployment, state.deployment_id].filter(Boolean))];
  proveOwnership(state, stale);
  if (dry) {
    say(`Dry run, nothing changed: ${state.name} (${state.project_id}) and its recorded deployments are proven ours. An update would deploy the settings above without the production address, check it at its own address, promote it, check it again, and then delete ${stale.join(", ") || "nothing"}.`);
    return;
  }
  const agent = await agentSigner();
  if (!agent && !unsignedOnly) fail("An update is promoted only after a request signed by a trusted agent is let through at the new deployment: set DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE, or add --without-signed-check to promote on the unsigned checks alone. Nothing was changed.");
  if (!agent) say("WARNING: --without-signed-check: the new deployment is promoted on the unsigned checks alone, so an update that refuses every agent would still serve production.");
  say(`Updating ${state.name} (${state.project_id}) in place: the same project and address, a new production deployment.`);
  await deployAndCheck(state, env, startedMs, agent);
}

/**
 * What the deployment at `origin` must show: an unsigned request refused 403 SIGNATURE_INVALID by the middleware, a
 * path with no route refused 403 ROUTE_NOT_ALLOWED, a request with the Host FOREIGN_HOST (signed for it by `agent`,
 * when given) not let through, refused by the middleware 403 REQUEST_UNSUPPORTED or by Vercel before it, and, with
 * `agent`, a request it signed let through to Demo Bank as that agent. With `deploymentId` each the middleware
 * answered must also be in that deployment's own decision records, since another deployment can give the same
 * answers. Retried for DEPLOY_READY_MS. Returns undefined when all hold (saying who refused the foreign Host), else
 * { problem, protection: Vercel answered before the middleware (a 401 or a redirect) and `bypass`, the secret, wasn't
 * given }.
 */
async function verifyAt(state, origin, { deploymentId, agent, bypass } = {}) {
  const cases = [
    { what: `an unsigned GET ${PROTECTED_PATH} refused 403 SIGNATURE_INVALID`, path: PROTECTED_PATH, want: { decision: "DENY", code: "SIGNATURE_INVALID" } },
    { what: `GET ${NO_ROUTE_PATH} (no route) refused 403 ROUTE_NOT_ALLOWED`, path: NO_ROUTE_PATH, want: { decision: "DENY", code: "ROUTE_NOT_ALLOWED" } },
    { what: `a GET ${PROTECTED_PATH} with Host ${FOREIGN_HOST}${agent ? `, signed by ${agent.id} for it,` : ""} not let through`, path: PROTECTED_PATH, host: FOREIGN_HOST, agent, want: { decision: "DENY", code: "REQUEST_UNSUPPORTED" } },
    ...(agent ? [{ what: `a GET ${PROTECTED_PATH} signed by ${agent.id} let through to Demo Bank as that agent`, path: PROTECTED_PATH, agent, allow: true, want: { decision: "ALLOW", signer: agent.id } }] : [])
  ];
  const since = new Date(Date.now() - 60000).toISOString();
  for (const until = Date.now() + Number(DEPLOY_READY_MS); cases.some(c => !c.done) && Date.now() < until; await sleep(cases.some(c => !c.done) ? 3000 : 0)) {
    for (const c of cases.filter(c => !c.done)) {
      // Past the deadline nothing more is sent, so each case keeps the last answer it got (not a request cut off at once).
      if (Date.now() >= until) break;
      // The request and its body read get at most 10 s, and never past the deadline.
      const signal = AbortSignal.timeout(Math.max(1, Math.min(10000, until - Date.now())));
      const url = `${c.host ? origin.replace(/^(https?:\/\/)[^/]+/, `$1${c.host}`) : origin}${c.path}`;
      const headers = { ...(bypass ? { "x-vercel-protection-bypass": bypass } : {}), ...(c.agent ? await c.agent.headers(url) : {}) };
      const answer = await (c.host ? sendAs(origin + c.path, c.host, headers, signal) : fetch(origin + c.path, { headers, redirect: "manual", signal })).catch(() => undefined);
      const body = answer ? await answer.json().catch(() => ({})) : {};
      const middleware = answer?.headers.get("x-dnsid-decision") === "deny", bank = answer?.headers.get("x-demo-bank") === "1";
      if (!c.host && answer && !middleware && !bank && (answer.status === 401 || (answer.status >= 300 && answer.status < 400))) {
        if (!bypass) return { protection: true, problem: `Vercel answered ${answer.status} at ${origin} before the middleware (Deployment Protection)` };
      }
      const ok = c.allow ? answer?.status === 200 && bank && body.agent === c.agent.id
        : c.host ? answer && !bank && answer.status >= 400 && (!middleware || (answer.status === 403 && body.reason === c.want.code))
        : answer?.status === 403 && middleware && body.reason === c.want.code;
      c.last = answer ? `${answer.status}${body.reason ? ` ${body.reason}` : ""} from ${middleware ? "the middleware" : bank ? "Demo Bank" : "Vercel"}` : "no answer";
      if (!ok) continue;
      // Refused by Vercel before the middleware, it has no decision record to find.
      if (c.host) c.by = middleware ? "the middleware" : `Vercel (${answer.status}), before the middleware`;
      if (c.host && !middleware) { c.done = true; continue; }
      (c.ids ??= []).push(answer.headers.get("x-vercel-id"));
      c.done = !deploymentId;
    }
    const answered = cases.filter(c => !c.done && c.ids?.length);
    if (deploymentId && answered.length) {
      const records = decisionRecords(vercel(["logs", "--project", state.project_id, "--deployment", deploymentId, "--since", since,
        "--json", "--limit", "1000"], state.team_id, Math.max(1000, until - Date.now())).out);
      for (const c of answered) {
        c.done = recordsFor(records, c.ids).some(record => Object.entries(c.want).every(([field, value]) => record[field] === value));
        if (!c.done) c.last += `, not yet in the decision records of ${deploymentId}`;
      }
    }
  }
  const left = cases.filter(c => !c.done);
  if (!left.length) say(`At ${origin}, the request with Host ${FOREIGN_HOST} was refused by ${cases.find(c => c.host).by}.`);
  return left.length ? { problem: `not shown within ${Number(DEPLOY_READY_MS) / 60000} minutes at ${origin}: ${left.map(c => `${c.what} (last: ${c.last ?? "not sent"})`).join("; ")}` } : undefined;
}

/** A GET of `url` naming `host` as its Host (fetch always sends the URL's own), its TLS name the URL's: { status, headers, json }. */
function sendAs(url, host, headers, signal) {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const request = (target.protocol === "https:" ? https : http).request(target, { headers: { ...headers, host }, servername: target.hostname, signal }, response => {
      let text = "";
      response.setEncoding("utf8").on("data", chunk => { text += chunk; }).on("error", reject);
      response.on("end", () => resolve({ status: response.statusCode, headers: { get: name => response.headers[name] ?? null }, json: async () => JSON.parse(text) }));
    });
    request.on("error", reject).end();
  });
}

/**
 * The project's Protection Bypass for Automation secret, made if it has none (as `vercel deploy --verify` does). Never
 * printed or kept. One this deploy or update made is revoked when it ends, whether it succeeded or failed; one that was
 * there is left. It is recorded as bypass_created in the state, and cleared only once the secret is revoked or the
 * project is read back without one: if this run is stopped first, or that read fails, the next update that needs
 * a secret uses that one and removes it.
 */
function bypassSecret(state) {
  // { secret } (undefined when the project has none), or undefined when the project couldn't be read.
  const read = () => {
    const answer = api(`/v9/projects/${state.project_id}`, state.team_id);
    if (answer.status === 200) return { secret: Object.entries(answer.body?.protectionBypass ?? {}).find(([, v]) => v?.scope === "automation-bypass")?.[0] };
  };
  let found = read();
  if (!found) return undefined;
  if (found.secret && !state.bypass_created) return found.secret;
  if (!found.secret) {
    say(`Adding a Protection Bypass for Automation secret to ${state.name}, to reach the new deployment's own address through Deployment Protection; it is removed when this run ends.`);
    writeState(Object.assign(state, { bypass_created: true })); // the records written after this keep it
    api(`/v1/projects/${state.project_id}/protection-bypass`, state.team_id, { method: "PATCH", body: "{}" });
    found = read();
  }
  const secret = found?.secret;
  beforeUnlock = () => {
    const revoked = secret && api(`/v1/projects/${state.project_id}/protection-bypass`, state.team_id, { method: "PATCH", body: JSON.stringify({ revoke: { secret, regenerate: false } }) });
    if (found && (!secret || revoked.status === 200)) {
      const { bypass_created, ...rest } = readState();
      writeState(rest);
      say(secret ? `Removed the Protection Bypass for Automation secret this run added to ${state.name}.` : `No Protection Bypass for Automation secret was made for ${state.name}.`);
    } else console.error(`[vercel] The Protection Bypass for Automation secret this run added to ${state.name} could NOT be removed (${found ? `answer ${revoked.status}` : "the project couldn't be read after it was asked for, so whether one was made is unknown"}): remove it in the project's Deployment Protection settings, (bypass_created stays in ${STATE}).`);
  };
  return secret;
}

/**
 * The shortest *.vercel.app alias of a deployment: its production address once it serves production. A promotion
 * assigns the aliases without listing them in the deployment's own `alias` field (empty after `vercel promote` on
 * 2026-11-30): they are read from the deployment's aliases (GET /v2/deployments/{id}/aliases), and that field too.
 */
function productionAddress(id, scope) {
  const listed = (api(`/v2/deployments/${id}/aliases`, scope).body?.aliases ?? []).map(entry => entry?.alias);
  const domain = [...listed, ...(api(`/v13/deployments/${id}`, scope).body?.alias ?? [])].filter(a => typeof a === "string" && a.endsWith(".vercel.app")).sort((a, b) => a.length - b.length)[0];
  return domain && `https://${domain}`;
}

/**
 * Deletes `id`, a deployment that failed its checks (and doesn't serve production), so its own address stops serving
 * it: its decision records are kept in a file first, and it is deleted only when read back as this project's. Returns
 * whether it is gone (answers 404); when it isn't, it stays recorded for the next update or teardown to delete.
 */
async function discard(state, id) {
  await keepRecords(state, undefined, { ids: [id], served: undefined, failed: true });
  const problem = deploymentProblem(api(`/v13/deployments/${id}`, state.team_id), state);
  if (problem) { say(`Not deleting ${id}: ${problem}.`); return false; }
  api(`/v13/deployments/${id}`, state.team_id, { method: "DELETE" });
  return api(`/v13/deployments/${id}`, state.team_id).status === 404;
}

async function deployAndCheck(state, env, startedMs, agent) {
  const scope = state.team_id;
  const upload = uploadHash(ROOT);
  // Every deployment, the first included, is made without the production address (--skip-domain): it is checked at
  // its own address, in its own decision records, and promoted only then, and checked again at the production address.
  const replaced = state.deployment_id;
  const previous = state;
  say("Deploying, without the production address until it is checked at its own address (Vercel installs the locked dependencies and builds on Node.js 24.x)…");
  const deploy = vercel(["deploy", "--prod", "--skip-domain", "--yes", "--json", "--project", state.project_id,
    ...Object.entries(env).flatMap(([name, value]) => ["--env", `${name}=${value}`])], scope);
  let deployment;
  try { deployment = findDeployment(JSON.parse(deploy.out.slice(deploy.out.indexOf("{")))); } catch { deployment = undefined; }
  // An update keeps the previous record until the new deployment is confirmed; only the new deployment's id is noted
  // (pending_deployment; one an earlier failed update left joins replaced_deployments), so it is deleted later if
  // this one fails, its build included. A first deploy has no previous record to keep.
  if (replaced && deployment) {
    state = { ...state, replaced_deployments: [...(state.replaced_deployments ?? []), state.pending_deployment].filter(Boolean), pending_deployment: deployment.id };
    writeState(state);
  }
  // With no deployment id in the answer nothing can be recorded, so nothing but the project's teardown deletes one Vercel made.
  const next = !replaced ? "Run scripts/teardown.sh to remove the project."
    : deployment ? "Run scripts/deploy.sh --update again (it deletes the deployment this one left), or scripts/teardown.sh to remove the project."
    : `No deployment id came back, so none is recorded and no update deletes one this left: delete any deployment other than ${replaced} in the project's Deployments page by hand, or run scripts/teardown.sh to remove the project.`;
  if (deploy.code !== 0 || !deployment) fail(`The deploy failed (exit ${deploy.code}): ${deploy.err.trim().split("\n").slice(-5).join(" | ")}\n${next}`);
  if (!replaced) writeState(state = { ...state, deployment_id: deployment.id, settings: env, upload_sha256: upload, phase: "deployed" });
  if (DEPLOY_STOP_AFTER === "deploy") { say("Stopping after deploy (DEPLOY_STOP_AFTER)."); return; }

  // A deployment that failed and doesn't serve production is deleted at once (its records kept first), so its own
  // address stops serving it; one that can't be is left recorded for the next update or teardown.
  const dropped = async () => {
    if (!await discard(state, deployment.id)) return `${deployment.id} could not be deleted, so it still answers at its own address: ${replaced ? "it is recorded as pending and the next update deletes it" : "scripts/teardown.sh deletes it with the project"}.`;
    writeState(state = replaced ? (({ pending_deployment, ...rest }) => rest)(state) : (({ deployment_id, ...rest }) => ({ ...rest, phase: "created" }))(state));
    return `${deployment.id} was deleted (its decision records kept first), so its own address no longer serves it.`;
  };

  // Checked at its own address first, in its own decision records: production still serves the previous deployment, or,
  // for a first deploy, nothing yet. Its own address is behind Deployment Protection under Vercel's default, Standard
  // Protection: reached then with the project's Protection Bypass for Automation secret, and said so.
  const own = DEPLOY_STAGED_ORIGIN ?? DEPLOY_READY_ORIGIN ?? `https://${deployment.url}`.replace(/^https:\/\/https:\/\//, "https://");
  say(`Checking the new deployment ${deployment.id} at its own address, before it serves production…`);
  let staged = await verifyAt(state, own, { deploymentId: deployment.id, agent });
  const ownProtected = Boolean(staged?.protection);
  if (staged?.protection) {
    say(`Its own address is behind Deployment Protection (${staged.problem.replace(/ before the middleware.*$/, "")} without the bypass secret).`);
    const bypass = bypassSecret(state);
    staged = bypass ? await verifyAt(state, own, { deploymentId: deployment.id, agent, bypass }) : { problem: `${staged.problem}, and no Protection Bypass for Automation secret could be read or made` };
  }
  if (staged) {
    const gone = await dropped();
    fail(`The new deployment ${deployment.id} was not promoted: ${staged.problem}.\n${replaced ? `Production still serves ${replaced} with the recorded settings, unchanged in ${STATE}.` : "The production address was never given to it."} ${gone} ${!replaced ? "Run scripts/teardown.sh to remove the project." : gone.includes("was deleted") ? "Correct what failed and run scripts/deploy.sh --update again, or scripts/teardown.sh to remove the project." : next}`);
  }
  say(`Promoting ${deployment.id} to production…`);
  const promoted = vercel(["promote", deployment.id, "--yes", "--timeout", "3m"], scope);
  const endpoint = state.endpoint ?? (promoted.code === 0 ? productionAddress(deployment.id, scope) : undefined);
  const live = promoted.code !== 0 ? { problem: `the promotion failed (exit ${promoted.code}: ${promoted.err.trim().split("\n").at(-1)})` }
    : !endpoint ? { problem: "it has no production address after its promotion" }
    : await verifyAt(state, DEPLOY_READY_ORIGIN ?? endpoint, { deploymentId: deployment.id, agent });
  if (live && !replaced) {
    fail(`Not ready at the production address: ${live.problem}.${live.protection ? " The team's Deployment Protection covers production domains: set it to Standard Protection (or None) for this project." : ""} Nothing served production before it, so there is nothing to roll back to. Run scripts/teardown.sh.`);
  }
  if (live) {
    // Production may now serve the new deployment: the previous one is put back and checked the same way.
    say(`The new deployment failed at production (${live.problem}). Rolling back to ${replaced}…`);
    const back = vercel(["rollback", replaced, "--yes", "--timeout", "3m"], scope);
    const restored = back.code !== 0 ? { problem: `the rollback failed (exit ${back.code}: ${back.err.trim().split("\n").at(-1)})` }
      : !previous.endpoint ? { problem: "no production address is recorded for it" }
      : await verifyAt(state, DEPLOY_READY_ORIGIN ?? previous.endpoint, { deploymentId: replaced, agent });
    // Only once production is shown to serve the previous deployment again is the failed one deleted.
    fail(`The update failed: ${live.problem}.\n${restored
      ? `The rollback to ${replaced} could NOT be verified (${restored.problem}): production may still serve ${deployment.id}. Check the project's Deployments page and promote ${replaced} by hand (Instant Rollback). The recorded settings are unchanged in ${STATE}; ${deployment.id} is recorded as pending and the next update deletes it.`
      : `Rolled back and checked: production serves the previous deployment ${replaced} again. The recorded settings are unchanged in ${STATE}; ${await dropped()}`}`);
  }
  if (state.endpoint && endpoint !== state.endpoint) fail(`The new deployment's address is ${endpoint}, not ${state.endpoint}: check the project's domains before using it.`);
  const readySeconds = Math.round((Date.now() - startedMs) / 1000);

  // The new records are saved first, naming every deployment still to delete (replaced_deployments), so an
  // interruption from here on leaves records that agree with production and a list the next update deletes.
  const stale = [...(state.replaced_deployments ?? []), replaced].filter(Boolean);
  // A short history of what was deployed before, for a rollback by hand.
  const history = replaced ? [...(previous.history ?? []), { deployment_id: replaced, settings: previous.settings, upload_sha256: previous.upload_sha256, replaced_at: new Date().toISOString() }].slice(-5) : [];
  const { pending_deployment, default_trust, ...kept } = state;
  const record = left => {
    state = { ...kept, ...(defaultTrust ? { default_trust: true } : {}), deployment_id: deployment.id, replaced_deployments: left, history, settings: env, upload_sha256: upload, phase: "deployed", endpoint };
    writeState(state);
    writeJson(DEPLOY_OUT, out(left));
  };
  const out = left => ({
    endpoint,
    protected_path: PROTECTED_PATH,
    restricted_path: RESTRICTED_PATH,
    deployment_url: `https://${deployment.url}`.replace(/^https:\/\/https:\/\//, "https://"),
    path_variants: PATH_VARIANTS,
    restricted_variants: RESTRICTED_VARIANTS,
    internal_headers: INTERNAL_HEADERS,
    project_id: state.project_id,
    project_name: state.name,
    team_id: scope,
    deployment_id: deployment.id,
    replaced_deployments: left,
    history,
    trusted_governance: env.DNSID_TRUSTED_GOVERNANCE,
    settings: env,
    upload_sha256: upload,
    deployment_url_protected: ownProtected,
    ready_seconds: readySeconds
  });
  record(stale);
  // Nothing may keep serving replaced settings at its own address: each deployment an update replaced (and any an
  // earlier update left) is deleted now that the new one answers, with its runtime logs. Their decision records are
  // kept in a file first, as teardown keeps them; those that can't be read are named, and the delete goes ahead.
  if (stale.length) {
    await keepRecords(state, undefined, { ids: stale, served: previous.endpoint ? replaced : undefined });
    say(`Deleting the ${stale.length} deployment(s) this update replaced, with their runtime logs.`);
    record(stale.filter(id => {
      // Read just before its delete: only a deployment of this project is deleted; any other is named and kept on the list.
      const problem = deploymentProblem(api(`/v13/deployments/${id}`, scope), state);
      if (problem) { say(`Not deleting ${id}: ${problem}.`); return true; }
      api(`/v13/deployments/${id}`, scope, { method: "DELETE" });
      return api(`/v13/deployments/${id}`, scope).status !== 404;
    }));
  }
  const left = state.replaced_deployments;
  say(`Working in ${readySeconds} s at ${endpoint}, promoted only after the same checks passed at its own address (${ownProtected ? "behind Deployment Protection, reached with the bypass secret" : "which Deployment Protection did not cover: its middleware answered there directly"}): an unsigned GET ${PROTECTED_PATH} and a path with no route are refused 403 by the middleware, in the new deployment's own decision records, and a request with another Host isn't let through; ${agent
    ? `a request signed by ${agent.id} is let through to Demo Bank.` : "deployed, not verified with a signed request (set DNSID_AGENT_ID and DNSID_AGENT_KEY_FILE to add one)."}`);
  say(`Deployment details: ${DEPLOY_OUT}`);
  if (dnssecNotice(env)) say(`WARNING: ${dnssecNotice(env)}`);
  if (left.length) fail(`${left.length} replaced deployment(s) still answer after delete, or aren't this project's, each serving its old settings at its own address: run scripts/deploy.sh --update again, or delete them in the project's Deployments page.`);
}

async function down(args) {
  const options = ["--discard-logs", "--require-logs", "--dry-run", "--yes", "--forget-missing"];
  if (args.some(arg => !options.includes(arg)) || (args.includes("--discard-logs") && args.includes("--require-logs"))) fail("usage: vercel.mjs down [--require-logs|--discard-logs] [--dry-run] [--yes] [--forget-missing]");
  const dry = args.includes("--dry-run"), option = args.find(arg => arg.endsWith("-logs"));
  if (!dry) lock();
  const state = readState();
  if (!state) { say(`Nothing to remove: no ${STATE}.`); return; }
  let id = state.project_id;
  if (!id) {
    const found = lookupOutcome(api(`/v9/projects/${state.name}`, state.team_id), state.started_at, state.owner_marker);
    if (found.kind === "unknown") fail(`Couldn't look up ${state.name}; nothing was deleted. Try again.`);
    // Not deleted, and the record kept: it is the only trace of a project that may still be ours.
    if (found.kind === "not-ours") fail(`${state.name} (${found.id}) existed before this deploy started, or doesn't carry the marker it set as its Development Command (missing or changed): it isn't proven ours, so it is left alone and ${STATE} is kept. If it is yours, delete it by hand (npx --yes vercel@65.16.0 project rm ${state.name} --confirm-name ${state.name}, or its Settings page), then delete ${STATE}; if not, delete only ${STATE}.`);
    id = found.kind === "ours" ? found.id : undefined;
  }
  // The deployment details are removed with the project only when they are that project's (deploy.json is not read
  // for anything else: one left by an earlier deployment is only named).
  const file = DEPLOY_OUT ?? path.join(STATE_DIR, "deploy.json");
  let earlier;
  try { earlier = fs.existsSync(file) && JSON.parse(fs.readFileSync(file, "utf8")).project_id !== id; } catch { earlier = true; }
  const details = Boolean(id) && !earlier && fs.existsSync(file);
  const forget = () => {
    if (details) { fs.rmSync(file); say(`Removed ${file}: the deployment it described is gone.`); }
    fs.rmSync(STATE);
    // The project link the CLI may write: its two files, then the folder if that leaves it empty.
    for (const name of ["project.json", "README.txt"]) if (fs.existsSync(path.join(ROOT, ".vercel", name))) fs.rmSync(path.join(ROOT, ".vercel", name));
    try { fs.rmdirSync(path.join(ROOT, ".vercel")); } catch { /* not there, or holds something else: left as it is */ }
  };
  if (!id) {
    say(`No project of ours was created for ${state.name}.${dry ? ` Dry run: nothing changed; teardown would remove ${STATE}.` : ""}`);
    if (!dry) forget();
    return;
  }
  // Read back before anything is deleted: the id, name, team and owner marker must all match the record.
  const project = api(`/v9/projects/${id}`, state.team_id);
  if (project.status === 404) {
    // An edited or stale id (or team) answers 404 too, so the record, the only trace of the project, is kept: it is
    // looked for by its recorded name and marker in the recorded team, and only --forget-missing gives the record up.
    const byName = api(`/v9/projects/${state.name}`, state.team_id);
    const found = byName.status === 200 ? projectProblem(byName, { ...state, project_id: byName.body?.id }) : byName.status === 404 ? "none" : `reading it answered ${byName.status || "nothing"}`;
    if (found === undefined) fail(`Project ${id} isn't there (404), but ${state.name} is, in team ${state.team_id}, as ${byName.body.id}, with this deploy's marker: nothing was deleted and ${STATE} is kept. If the recorded id is wrong, correct project_id in ${STATE} to ${byName.body.id} and run this again.`);
    if (found !== "none") fail(`Project ${id} isn't there (404), and ${state.name} ${found.startsWith("reading") ? `can't be looked up (${found})` : `isn't proven ours (${found})`}: nothing was deleted and ${STATE} is kept.`);
    const gone = `Project ${state.name} isn't there by its recorded id (${id}) or its name in team ${state.team_id} (both 404): it was deleted, or the record's ids are wrong.`;
    const would = `${STATE}${details ? ` and ${file}` : ""}`;
    if (dry) { say(`${gone} Dry run, nothing changed: with --forget-missing, teardown would remove ${would}; without it, it keeps them.`); return; }
    if (!args.includes("--forget-missing")) fail(`${gone} Nothing was deleted and ${STATE} is kept. If the project is gone, run this again with --forget-missing to remove ${would}.`);
    say(`${gone} --forget-missing: removing ${would}.`);
    forget();
    return;
  }
  const problem = projectProblem(project, { ...state, project_id: id });
  if (problem) fail(`${state.name} (${id}): ${problem}. It isn't proven ours, so nothing was deleted and ${STATE} is kept. If it is yours, delete it in its Settings page, then delete ${STATE}; if not, delete only ${STATE}.`);
  if (earlier) say(`${file} isn't of ${state.name} (an earlier deployment's, or unreadable): it is left as it is and not used.`);
  const recorded = [state.deployment_id, state.pending_deployment, ...(state.replaced_deployments ?? [])].filter(Boolean);
  const what = `project ${state.name} (${id}) with all its deployments (recorded: ${recorded.join(", ") || "none"}), environment variables and runtime logs`;
  if (dry) { say(`Dry run, nothing changed: ${state.name} matches the record (id, name, team, owner marker). Teardown would delete ${what}, then remove ${STATE}${details ? ` and ${file}` : ""}.`); return; }
  if (!await confirmed(args, what)) fail("Not confirmed: nothing was deleted.");
  // The runtime logs, the decision records with them, go with the project: they are kept in a file first.
  await keepRecords({ ...state, project_id: id }, option);
  say(`Deleting ${state.name} (${id}): its deployments, environment variables and runtime logs go with it.`);
  const removed = api(`/v9/projects/${id}`, state.team_id, { method: "DELETE" });
  const after = api(`/v9/projects/${id}`, state.team_id);
  if (after.status !== 404) fail(`Project ${id} still answers ${after.status} after delete (answer ${removed.status}); state kept in ${STATE}. Try again.`);
  say(`Removed project ${state.name} (${id}) with all its deployments, environment variables and logs.`);
  // The 404 above is the project API's. The address is dropped a little later, and is no longer this deployment's.
  if (state.endpoint) say(`${state.endpoint} may still answer for a short while, until Vercel stops serving the deleted project: send it no more signed requests.`);
  // The deployment details describe a deployment that is gone: that one file, written by the deploy, goes too, so
  // the live tests and anything else that reads it can't take it for a live deployment.
  forget();
}

/**
 * Teardown's confirmation: --yes, or CI set (an automated runner, which has always run scripts/teardown.sh with no
 * prompt); from a terminal it asks once; anywhere else it refuses (scripts/teardown.sh --dry-run lists what would go).
 */
async function confirmed(args, what) {
  if (args.includes("--yes") || (process.env.CI && process.env.CI !== "false")) return true;
  if (!process.stdin.isTTY) fail(`Not run from a terminal: add --yes to delete ${what} (--dry-run lists it and changes nothing). Nothing was deleted.`);
  const prompt = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer = await prompt.question(`[vercel] Delete ${what}? [y/N] `);
  prompt.close();
  return /^y(es)?$/i.test(answer.trim());
}

/**
 * Keeps, in $STATE_DIR/decisions-<time>.jsonl, the decision records of every deployment the state records: the
 * serving one, one a failed update left (pending_deployment) and any replaced one not yet deleted. Read again every
 * 10 s (or a quarter of DEPLOY_EXPORT_MS) for DEPLOY_EXPORT_MS (2 minutes) while the logs can't be read or the
 * deployment that passed readiness shows none; then it says which weren't kept, and the project is deleted anyway,
 * unless `option` is --require-logs: then it exits naming what is still deployed. --discard-logs reads nothing.
 * For an update, `replaced` names the deployments it is about to delete ({ ids, served: the one that passed
 * readiness, if any }): theirs are kept instead, the same way, and the delete always goes ahead.
 */
async function keepRecords(state, option, replaced) {
  if (option === "--discard-logs") { say("The decision records aren't read, as --discard-logs asks: they go with the project."); return; }
  const ids = [...new Set((replaced?.ids ?? [state.deployment_id, state.pending_deployment, ...(state.replaced_deployments ?? [])]).filter(Boolean))];
  if (!ids.length) { say(`No deployment of ${state.name} is recorded, so there are no decision records to keep.`); return; }
  if (!replaced && !state.endpoint) say(`No deployment of ${state.name} passed readiness; the records of its recorded deployments are kept if there are any.`);
  // The deployment that passed readiness has at least the record of its unsigned refusal.
  const served = replaced ? replaced.served : state.endpoint && state.deployment_id;
  const since = new Date(state.started_at).toISOString();
  const pause = Math.min(10000, Number(DEPLOY_EXPORT_MS) / 4);
  let results;
  for (const until = Date.now() + Number(DEPLOY_EXPORT_MS); ; await sleep(pause)) {
    // Each read gets only what is left of the export's time (at least 1 s), so a CLI that hangs can't hold it longer.
    results = ids.map(dpl => ({ dpl, ...decisions({ ...state, deployment_id: dpl }, since, { required: dpl === served, timeout: Math.max(1000, until - Date.now()) }) }));
    if (!results.some(r => r.retry) || Date.now() + pause > until) break;
  }
  const problems = results.filter(r => r.problem).map(r => `${r.dpl}: ${r.problem}`).join("; ");
  const within = `within ${Number(DEPLOY_EXPORT_MS) / 1000} s (${problems})`;
  const these = replaced ? ` of the ${ids.length} deployment(s) this ${replaced.failed ? "run made and is deleting, as it failed its checks" : "update replaced"}` : "";
  if (problems && option === "--require-logs") fail(`The decision records couldn't all be kept ${within}; nothing was deleted, as --require-logs asks. Still deployed: project ${state.name} (${state.project_id}) with ${ids.join(", ")}${state.endpoint ? `, serving ${state.endpoint}` : ""}. To delete it all, these logs with it: scripts/teardown.sh`);
  if (problems) say(`The decision records${these} were NOT all kept ${within}: those not kept are deleted with ${replaced ? "them." : "the project. (scripts/teardown.sh --require-logs deletes nothing when they can't be kept.)"}`);
  const records = results.flatMap(r => r.records);
  if (!records.length) return;
  const kept = path.join(STATE_DIR, `decisions-${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`);
  fs.writeFileSync(kept, records.map(record => `${JSON.stringify(record)}\n`).join(""));
  say(`Kept ${records.length} decision records${these || ` of ${ids.length} deployment(s)`} in ${kept}.`);
}

const LOG_LIMIT = 10000;
/**
 * The decision records of `deploy`'s deployment since `since`: { records, problem (why they can't all be kept: the
 * logs unread, the entry limit reached, or none found where `required`, a deployment that answered readiness with
 * one), retry (whether waiting may help), note (the entry limit reached, for `logs`) }.
 */
function decisions(deploy, since, { required = true, timeout = Number(DEPLOY_EXPORT_MS) } = {}) {
  // No --query: filtered with source:middleware, the 2026-11-18 live run read none of its records. They are found by
  // their own "dnsid.authorization" marker instead.
  const read = vercel(["logs", "--project", deploy.project_id, "--deployment", deploy.deployment_id, "--since", since,
    "--json", "--limit", String(LOG_LIMIT)], deploy.team_id, timeout);
  if (read.code !== 0) return { records: [], retry: true, problem: `vercel logs exit ${read.code}: ${read.err.trim().split("\n").at(-1)?.replace(/(team|prj|dpl)_[A-Za-z0-9]+/g, "$1_<id>")}` };
  const records = decisionRecords(read.out, { all: true });
  // The CLI ends --json output with a summary line whose pagination.hasMore says entries were left out.
  const lines = read.out.split("\n").filter(line => line.trim());
  const full = /"hasMore":\s*true/.test(lines.at(-1) ?? "") || lines.filter(line => !line.includes('"type":"summary"')).length >= LOG_LIMIT;
  if (full) return { records, note: `the ${LOG_LIMIT}-entry limit was reached, so this may be incomplete: export again from the last record's time`, problem: `the ${LOG_LIMIT}-entry limit was reached, so the export is incomplete` };
  if (!records.length && required) return { records, retry: true, problem: `no decision record since ${since}, though the deployment answered readiness with one: the logs may not have arrived yet, or are past their retention` };
  return { records };
}

/** The deployment's decision records, one JSON line each, with no team, project or deployment id in what is printed. */
function logs(since = new Date(Date.now() - 3600000).toISOString()) {
  const file = DEPLOY_OUT ?? path.join(STATE_DIR, "deploy.json");
  if (!fs.existsSync(file)) fail(`No deployment recorded in ${file}: nothing to read.`);
  const { records, problem, note } = decisions(JSON.parse(fs.readFileSync(file, "utf8")), since);
  for (const record of records) console.log(JSON.stringify(record));
  if (problem && !note) fail(problem);
  console.error(`[vercel] ${records.length} decision records since ${since}${note ? `; ${note}` : ""}.`);
}

const command = process.argv[2];
if (command === "check" && process.argv[3] === "--update") updatedSettings(readState(), process.argv.slice(4));
else if (command === "check") settings({ show: true });
else if (command === "up") await up();
else if (command === "update") await update(process.argv.slice(3));
else if (command === "down") await down(process.argv.slice(3));
else if (command === "logs") logs(process.argv[3]);
else fail("usage: vercel.mjs check [--update [--remove <setting>]…]|up|update [--remove <setting>]… [--dry-run] [--without-signed-check]|down [--require-logs|--discard-logs] [--dry-run] [--yes] [--forget-missing]|logs [<ISO time>]");
