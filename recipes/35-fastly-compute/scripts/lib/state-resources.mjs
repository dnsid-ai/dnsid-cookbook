// What a deployment's Terraform state holds, for teardown.sh and deploy.sh: each resource and its name, and whether this
// recipe made it (one of the resources infra/main.tf declares, its name carrying the state's own suffix, the policy
// entries in the recipe's own Config Store). Exits 1 when anything else is there, or when the suffix kept beside the
// state isn't the state's: teardown destroys everything in the state, so it refuses then, and says for each what to run.
//   node scripts/lib/state-resources.mjs <terraform.tfstate> [suffix]
import { readFileSync } from "node:fs";
import path from "node:path";

// infra/main.tf's resources, and the name each carries before its suffix (none: the resource has no name).
const OURS = {
  "random_id.suffix": null,
  "fastly_secretstore.secrets": "dnsid-edge-secrets",
  "fastly_kvstore.evidence": "dnsid-edge-evidence",
  "fastly_configstore.policy": "dnsid-edge-policy",
  "fastly_configstore_entries.policy": null,
  "fastly_configstore.policy_b": "dnsid-edge-policy-b",
  "fastly_configstore_entries.policy_b": null,
  "fastly_service_compute.demo_bank": "dnsid-demo-bank",
  "fastly_service_compute.verifier": "dnsid-edge"
};
// How a resource of the recipe's own kinds is deleted with the Fastly CLI, by its id.
const DELETE = {
  fastly_service_compute: "fastly service delete --force --service-id", fastly_configstore: "fastly config-store delete --store-id",
  fastly_secretstore: "fastly secret-store delete --store-id", fastly_kvstore: "fastly kv-store delete --store-id"
};

const [file, given] = process.argv.slice(2);
const stateDir = path.dirname(path.resolve(file));
const resources = JSON.parse(readFileSync(file, "utf8")).resources ?? [];
const top = (type, name) => resources.find(r => !r.module && r.type === type && r.name === name)?.instances?.[0]?.attributes;
const suffix = top("random_id", "suffix")?.hex || given || "";
// Each slot's entries must be in that slot's own store.
const storeIds = { policy: top("fastly_configstore", "policy")?.id, policy_b: top("fastly_configstore", "policy_b")?.id };
const flagged = [];
for (const r of resources.filter(r => r.mode !== "data")) {
  const address = `${r.module ? `${r.module}.` : ""}${r.type}.${r.name}`;
  for (const instance of r.instances ?? []) {
    const { name = null, id, store_id } = instance.attributes ?? {};
    const at = `${address}${instance.index_key === undefined ? "" : `[${JSON.stringify(instance.index_key)}]`}`;
    const ours = !r.module && address in OURS && instance.index_key === undefined &&
      (OURS[address] === null ? name === null : Boolean(suffix) && name === `${OURS[address]}-${suffix}`) &&
      (r.type !== "fastly_configstore_entries" || (Boolean(storeIds[r.name]) && store_id === storeIds[r.name]));
    console.log(`   ${ours ? "" : "NOT MADE BY THIS RECIPE: "}${at}${name ? `  ${name}` : ""}`);
    if (!ours) flagged.push({ at, ours: address in OURS, id, type: r.type });
  }
}
const tf = `TF_DATA_DIR="${stateDir}/.terraform" terraform -chdir=infra state rm`;
for (const f of flagged) {
  console.log(`     to leave ${f.at} in Fastly and out of this state: ${tf} '${f.at}'`);
  // Only one of the recipe's own resources (renamed, or another deployment's) may be this deployment's to delete.
  if (f.ours && DELETE[f.type] && f.id) console.log(`     if it is this deployment's, delete it too, with the user's approval: ${DELETE[f.type]} ${f.id}`);
}
const stale = Boolean(given) && Boolean(top("random_id", "suffix")?.hex) && given !== suffix;
if (stale) {
  const kept = path.join(stateDir, "suffix");
  console.log(`   the suffix kept in ${kept} (${given}) isn't this state's (${suffix}): an earlier deployment whose cleanup wasn't confirmed.`);
  console.log(`     tear this one down, then check the account again for the earlier one: printf '%s\\n' ${suffix} > "${kept}" && STATE_DIR="${stateDir}" scripts/teardown.sh && printf '%s\\n' ${given} > "${kept}" && STATE_DIR="${stateDir}" scripts/teardown.sh`);
}
process.exit(flagged.length || stale ? 1 : 0);
