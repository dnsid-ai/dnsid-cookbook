// Teardown's ownership check (scripts/lib/ownership.mjs) directly, with a fake Fastly API: what the account must show
// before anything is destroyed, with the policy in either of its two slots. teardown.sh's own use of it, with stand-ins
// for terraform, curl and the Fastly CLI, is in scripts.test.mjs.
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { HttpError } from "../../scripts/lib/inventory.mjs";
import { MARKER, checkOwnership } from "../../scripts/lib/ownership.mjs";

const r = (type, name, attributes) => ({ mode: "managed", type, name, instances: [{ attributes }] });
const STATE = { resources: [
  r("fastly_configstore", "policy", { id: "cfg-a", name: "dnsid-edge-policy-a1b2c3d4" }),
  r("fastly_configstore", "policy_b", { id: "cfg-b", name: "dnsid-edge-policy-b-a1b2c3d4" }),
  r("fastly_secretstore", "secrets", { id: "sec-1", name: "dnsid-edge-secrets-a1b2c3d4" }),
  r("fastly_kvstore", "evidence", { id: "kv-1", name: "dnsid-edge-evidence-a1b2c3d4" }),
  r("fastly_service_compute", "verifier", { id: "svc-1", name: "dnsid-edge-a1b2c3d4" }),
  r("fastly_service_compute", "demo_bank", { id: "svc-2", name: "dnsid-demo-bank-a1b2c3d4" })
] };
const service = (id, name) => ({ id, name, comment: `x. ${MARKER}`, customer_id: "cust-1", version: { number: 4 }, active_version: { number: 3 } });
const ACCOUNT = {
  "/current_user": { customer_id: "cust-1" },
  "/resources/stores/config/cfg-a": { id: "cfg-a", name: "dnsid-edge-policy-a1b2c3d4" },
  "/resources/stores/config/cfg-b": { id: "cfg-b", name: "dnsid-edge-policy-b-a1b2c3d4" },
  "/resources/stores/secret/sec-1": { id: "sec-1", name: "dnsid-edge-secrets-a1b2c3d4" },
  "/resources/stores/kv/kv-1": { name: "dnsid-edge-evidence-a1b2c3d4" },
  "/service/svc-1/details": service("svc-1", "dnsid-edge-a1b2c3d4"),
  "/service/svc-2/details": service("svc-2", "dnsid-demo-bank-a1b2c3d4"),
  "/service/svc-1/version/3/resource": [{ name: "dnsid_edge_config", resource_id: "cfg-b" }, { name: "dnsid_edge_secrets", resource_id: "sec-1" }],
  "/service/svc-2/version/3/resource": [{ name: "dnsid_edge_secrets", resource_id: "sec-1" }, { name: "dnsid_edge_evidence", resource_id: "kv-1" }]
};
const check = (changes = {}, recorded = "cust-1") => {
  const answers = { ...ACCOUNT, ...changes };
  return checkOwnership(STATE, recorded, async p => {
    if (answers[p] instanceof Error) throw answers[p];
    if (answers[p] === undefined) throw new HttpError(`${p}: not found`, 404);
    return structuredClone(answers[p]);
  });
};
const svc1 = changes => ({ "/service/svc-1/details": { ...ACCOUNT["/service/svc-1/details"], ...changes } });

describe("the ownership check (scripts/lib/ownership.mjs)", () => {
  test("this deployment's, its policy linked in slot B: shown, the active version's links checked, not the newer draft's", async () => {
    const { shown, mismatches } = await check();
    assert.deepEqual(mismatches, []);
    assert.ok(shown.includes("fastly_service_compute.verifier dnsid-edge-a1b2c3d4: active version 3 links this deployment's stores"));
  });

  test("refuses whatever the account shows isn't this deployment's", async () => {
    for (const [what, changes, said] of [
      ["another name", svc1({ name: "orders-api" }), /Fastly names it orders-api/],
      ["another id answered", svc1({ id: "svc-9" }), /its id is svc-9/],
      ["no marker", svc1({ comment: "orders" }), /lacks the recipe's marker/],
      ["no comment at all", svc1({ comment: null }), /lacks the recipe's marker/],
      ["another account", svc1({ customer_id: "cust-2" }), /it is in account cust-2/],
      ["a link named twice", { "/service/svc-1/version/3/resource": [...ACCOUNT["/service/svc-1/version/3/resource"], { name: "dnsid_edge_config", resource_id: "cfg-a" }] }, /links dnsid_edge_config to cfg-b, cfg-a/],
      ["a missing link", { "/service/svc-2/version/3/resource": [{ name: "dnsid_edge_secrets", resource_id: "sec-1" }] }, /links dnsid_edge_evidence to nothing/],
      ["the policy linked to neither slot", { "/service/svc-1/version/3/resource": [{ name: "dnsid_edge_config", resource_id: "cfg-x" }, { name: "dnsid_edge_secrets", resource_id: "sec-1" }] }, /to cfg-x, not fastly_configstore\.policy cfg-a or fastly_configstore\.policy_b cfg-b/],
      ["a store renamed", { "/resources/stores/kv/kv-1": { name: "orders-kv" } }, /Fastly names it orders-kv/],
      ["a never-activated service whose latest version links another store", { ...svc1({ active_version: null }), "/service/svc-1/version/4/resource": [{ name: "dnsid_edge_config", resource_id: "cfg-x" }] }, /latest version \(never activated\) 4 links dnsid_edge_config to cfg-x/]
    ]) {
      const { mismatches } = await check(changes);
      assert.ok(mismatches.some(m => said.test(m)), `${what}: ${mismatches.join(" | ")}`);
    }
    assert.match((await check({}, "cust-7")).mismatches[0], /signed in to account cust-1, but the deployment was made in cust-7/);
  });

  test("an answer it can't read is \"couldn't tell\", never a pass", async () => {
    for (const [what, changes] of [
      ["no customer_id", { "/current_user": { id: "user-1" } }],
      ["links not a list", { "/service/svc-1/version/3/resource": { name: "x" } }],
      ["a 503", { "/service/svc-1/details": new HttpError("/service/svc-1/details: the request failed", 503) }],
      ["a network failure", { "/current_user": new Error("connection reset") }]
    ]) await assert.rejects(check(changes), what);
  });
});
