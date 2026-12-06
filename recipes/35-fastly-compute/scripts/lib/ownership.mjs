#!/usr/bin/env node
// Teardown's proof, read from Fastly before anything is destroyed, that what the Terraform state names is this
// deployment, in the account deploy.sh recorded making it in. Fastly's API reference
// (https://www.fastly.com/documentation/reference/api/):
//   the account   GET /current_user                           account/user: customer_id, the one recorded
//   each service  GET /service/{id}/details                   services/service: its id, name, account and the comment
//                                                             infra/main.tf gives it (the ownership marker)
//                 GET /service/{id}/version/{n}/resource      services/resource: the active version (not the newest
//                                                             draft) links this deployment's stores by name and id,
//                                                             each link name once; the policy link may name either
//                                                             of the two policy slots
//   each store    GET /resources/stores/{config|secret|kv}/{id}  services/resources/*-store: its name, and its id where
//                                                             the answer has one (a KV store's may not)
// A service never activated (a deploy from nothing that stopped first) has its latest version's links checked instead
// (`version` in the details, whose meaning Fastly doesn't document: a live-validation gate); with no version named at all
// there are no links to check, and its name, account and marker must still match. A resource the API answers 404 for is already gone, and said so.
// With no account recorded (a deployment made by earlier scripts, or the file lost), --record-signed-in-account takes
// the signed-in account as the deployment's only if every resource in the state shows it: each service in it, with its
// name, marker and links, and no resource gone. teardown.sh records it then.
//   node scripts/lib/ownership.mjs <terraform.tfstate> <recorded account file> [--record-signed-in-account]
//   node scripts/lib/ownership.mjs --account        prints the signed-in account's id
// FASTLY_API_TOKEN in the environment; requests go through curl. Exit 0: shown. Exit 1: what didn't match, one line
// each. Exit 2: it couldn't be checked.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { apiGet, HttpError } from "./inventory.mjs";

export const MARKER = "Made by the dnsid-fastly-compute quick start.";
const STORES = { "fastly_configstore.policy": "config", "fastly_configstore.policy_b": "config", "fastly_secretstore.secrets": "secret", "fastly_kvstore.evidence": "kv" };
// The links infra/main.tf gives each service: link name → the stores it may link (the policy: either slot).
const LINKS = {
  "fastly_service_compute.verifier": { dnsid_edge_config: ["fastly_configstore.policy", "fastly_configstore.policy_b"], dnsid_edge_secrets: ["fastly_secretstore.secrets"] },
  "fastly_service_compute.demo_bank": { dnsid_edge_secrets: ["fastly_secretstore.secrets"], dnsid_edge_evidence: ["fastly_kvstore.evidence"] }
};

export async function signedInAccount(get) {
  const id = (await get("/current_user"))?.customer_id;
  if (typeof id !== "string" || !id) throw new Error("/current_user: the answer has no customer_id");
  return id;
}

/** Checks the state's services and stores against Fastly. Returns { shown: [...], mismatches: [...] }. */
export async function checkOwnership(state, recordedAccount, get, { adopt = false } = {}) {
  const shown = [];
  const mismatches = [];
  const account = await signedInAccount(get);
  adopt = adopt && !recordedAccount;
  if (adopt) {
    recordedAccount = account;
    shown.push(`account ${account}: signed in; no account was recorded, so it is this deployment's only if every resource below shows it`);
  } else if (!recordedAccount) mismatches.push("no account was recorded for this deployment, so it can't be shown to be the signed-in one's (teardown.sh --record-signed-in-account checks every resource against the signed-in account, and records it)");
  else if (account !== recordedAccount) mismatches.push(`signed in to account ${account}, but the deployment was made in ${recordedAccount}`);
  else shown.push(`account ${account}: the one the deployment was made in`);

  const inState = {};
  for (const r of state.resources ?? []) if (r.mode === "managed" && !r.module) inState[`${r.type}.${r.name}`] = r.instances?.[0]?.attributes ?? {};
  const gone = (error, address, id) => {
    if (!(error instanceof HttpError && error.status === 404)) return false;
    if (adopt) mismatches.push(`${address} ${id}: Fastly has no such resource, so it can't show account ${account}`);
    else shown.push(`${address} ${id}: already gone`);
    return true;
  };

  for (const [address, kind] of Object.entries(STORES).filter(([a]) => inState[a]?.id)) {
    const { id, name } = inState[address];
    let store;
    try {
      store = await get(`/resources/stores/${kind}/${encodeURIComponent(id)}`);
    } catch (error) {
      if (!gone(error, address, id)) throw error;
      continue;
    }
    if (store?.name !== name) mismatches.push(`${address} ${id}: Fastly names it ${store?.name ?? "nothing"}, the state ${name}`);
    else if (store.id !== undefined && store.id !== id) mismatches.push(`${address}: Fastly answered for id ${store.id}, the state has ${id}`);
    else shown.push(`${address} ${name}${store.id === undefined ? " (by name: the answer has no id)" : ""}`);
  }

  for (const [address, links] of Object.entries(LINKS).filter(([a]) => inState[a]?.id)) {
    const { id, name } = inState[address];
    let service;
    try {
      service = await get(`/service/${encodeURIComponent(id)}/details`);
    } catch (error) {
      if (!gone(error, address, id)) throw error;
      continue;
    }
    const wrong = [];
    if (service?.id !== id) wrong.push(`its id is ${service?.id}`);
    if (service?.name !== name) wrong.push(`Fastly names it ${service?.name ?? "nothing"}, the state ${name}`);
    if (service?.customer_id !== recordedAccount) wrong.push(`it is in account ${service?.customer_id ?? "unknown"}`);
    if (!String(service?.comment ?? "").includes(MARKER)) wrong.push("its comment lacks the recipe's marker");
    const number = v => (typeof v === "number" ? v : v?.number);
    const active = number(service?.active_version);
    const version = active ?? number(service?.version);
    const which = active ? "active version" : "latest version (never activated)";
    if (!wrong.length && version) {
      const answer = await get(`/service/${encodeURIComponent(id)}/version/${version}/resource`);
      if (!Array.isArray(answer)) throw new Error(`/service/${id}/version/${version}/resource: the answer isn't an array`);
      for (const [link, stores] of Object.entries(links)) {
        const ids = stores.filter(s => inState[s]?.id).map(s => inState[s].id);
        if (!ids.length) continue;
        const found = answer.filter(l => l?.name === link).map(l => l?.resource_id);
        if (found.length !== 1 || !ids.includes(found[0])) wrong.push(`${which} ${version} links ${link} to ${found.join(", ") || "nothing"}, not ${stores.filter(s => inState[s]?.id).map(s => `${s} ${inState[s].id}`).join(" or ")}`);
      }
    }
    if (wrong.length) mismatches.push(`${address} ${id}: ${wrong.join("; ")}`);
    else shown.push(`${address} ${name}: ${version ? `${which} ${version} links this deployment's stores` : "never activated, so it has no links to check"}`);
  }
  return { shown, mismatches };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    if (process.argv[2] === "--account") {
      process.stdout.write(`${await signedInAccount(apiGet)}\n`);
      process.exit(0);
    }
    const state = JSON.parse(readFileSync(process.argv[2], "utf8"));
    let recorded = "";
    try { recorded = readFileSync(process.argv[3], "utf8").trim(); } catch { /* none recorded */ }
    const { shown, mismatches } = await checkOwnership(state, recorded, apiGet, { adopt: process.argv[4] === "--record-signed-in-account" });
    for (const line of shown) console.log(`   shown on Fastly: ${line}`);
    for (const line of mismatches) console.log(`   DOESN'T MATCH: ${line}`);
    process.exit(mismatches.length ? 1 : 0);
  } catch (error) {
    console.error(`ownership couldn't be checked: ${error.message}`);
    process.exit(2);
  }
}
