// What applying deploy.sh's saved plan does to the verifier's policy, said before it is applied: each Config Store
// entry kept, changed (deployed value → planned value), new or removed.
//   terraform show -json <plan> | node scripts/lib/policy-plan.mjs [<slot written: a|b> <the active slot's entries, JSON>]
// Over a deployment the entries the plan writes are compared with what the active version serves now (its slot's
// entries as Fastly holds them), not with the slot's own old contents.
// A deployment from nothing: the plan doesn't hold the entries yet (the two host names carry the random suffix the apply
// makes, and the Fastly provider then reports the whole map as known after apply), so each entry is read from
// infra/main.tf as it is written there, with the trust lists from the plan's own variables. Nothing is guessed: a value
// that can't be known before the apply is said as "(known after apply)".
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const UNKNOWN = "(known after apply)";

/** A trust input as infra/policy.tf writes it to the Config Store: spaces and empty items removed, case kept. */
export const cleaned = value => String(value).replaceAll(" ", "").split(",").filter(Boolean).join(",");

/**
 * The entries main.tf's `policy` local writes, as far as they are known before an apply
 * from nothing: a quoted string as it is written; `local.trusted_accounts` and `local.trusted_internal` from the plan's
 * variables (their defaults included), cleaned as infra/policy.tf cleans them; anything else, the two host names among
 * them, UNKNOWN.
 */
export function entriesBeforeApply(plan, mainTf) {
  const block = /^  policy = \{([\s\S]*?)\n  \}/m.exec(mainTf)?.[1] ?? "";
  const input = name => (typeof plan.variables?.[name]?.value === "string" ? cleaned(plan.variables[name].value) : UNKNOWN);
  const locals = { "local.trusted_accounts": () => input("trusted_governance"), "local.trusted_internal": () => input("restricted_governance") };
  const entries = {};
  for (const line of block.split("\n")) {
    // "<key>" = "<a quoted string without interpolation>" or a reference; a trailing comment is allowed after either.
    const [, key, literal, reference] = /^\s*"([^"]+)"\s*=\s*(?:"([^"$]*)"|([A-Za-z_][\w.]*))\s*(?:(?:#|\/\/).*)?$/.exec(line) ?? [];
    if (key) entries[key] = literal ?? locals[reference]?.() ?? UNKNOWN;
    else if (/^\s*"([^"]+)"\s*=/.test(line)) entries[/^\s*"([^"]+)"/.exec(line)[1]] = UNKNOWN;
  }
  return entries;
}

/** One line per Config Store entry: `== policy <key>: kept|new|CHANGED|REMOVED …`. */
export function policyLines(plan, mainTf, { slot = "a", serving } = {}) {
  const address = `fastly_configstore_entries.${slot === "b" ? "policy_b" : "policy"}`;
  const change = (plan.resource_changes ?? []).find(c => c.address === address)?.change ?? {};
  const before = serving ?? change.before?.entries ?? {}, unknown = change.after_unknown?.entries;
  const after = unknown === true ? entriesBeforeApply(plan, mainTf) : change.after?.entries ?? {};
  const lines = [];
  if (unknown === true) {
    lines.push(Object.keys(after).length
      ? "== policy: the plan doesn't hold the entries yet (the host names carry the suffix the apply makes); as infra/main.tf and the plan's inputs give them:"
      : "== policy: the plan doesn't hold the entries yet, and infra/main.tf's entries block couldn't be read: they are known only after the apply");
  }
  for (const key of [...new Set([...Object.keys(before), ...Object.keys(after), ...Object.keys(unknown === true ? {} : unknown ?? {})])].sort()) {
    const planned = unknown !== true && unknown?.[key] === true ? UNKNOWN : after[key];
    const line = !(key in before) ? `new: ${planned}`
      : planned === undefined ? `REMOVED (was ${before[key]})`
      : planned === before[key] ? `kept: ${planned}` : `CHANGED: ${before[key]} -> ${planned}`;
    lines.push(`== policy ${key}: ${line}`);
  }
  return lines;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const mainTf = readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../../infra/main.tf"), "utf8");
  const [slot, serving] = process.argv.slice(2);
  for (const line of policyLines(JSON.parse(readFileSync(0, "utf8")), mainTf, { slot, serving: serving ? JSON.parse(serving) : undefined })) console.log(line);
}
