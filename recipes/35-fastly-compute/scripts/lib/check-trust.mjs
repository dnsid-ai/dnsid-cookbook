// The trust lists for /accounts and /internal, checked by the verifier's own policy loader (src/verifier/config.js)
// before deploy.sh creates or changes anything: a list the deployed verifier would refuse (config_unavailable on every
// request) is never deployed. Each value is what Terraform writes (infra/policy.tf: spaces and empty items removed).
//   node scripts/lib/check-trust.mjs '<DNSID_TRUSTED_GOVERNANCE>' ['<restricted_governance>, default infra/variables.tf's']
import { loadPolicy } from "../../src/verifier/config.js";

const clean = value => String(value ?? "").replaceAll(" ", "").split(",").filter(Boolean).join(",");
const [accounts, internal = "restricted.dnsid-edge.invalid"] = process.argv.slice(2);
const entries = { host: "edge.invalid", origin_host: "origin.invalid", routes: "accounts,internal", "trusted.accounts": clean(accounts), "trusted.internal": clean(internal) };
try {
  loadPolicy(key => entries[key] ?? null);
} catch (error) {
  const detail = error.detail ?? error.message;
  console.error(`the trust list for /${/^trusted\.(\w+)/.exec(detail)?.[1] ?? "accounts"} would be refused by the verifier: ${detail}`);
  process.exit(1);
}
