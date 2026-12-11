// Teardown's account inventory (scripts/lib/inventory.mjs): every page of every listing, and an
// inventory that can't be completed is a failure, never "nothing left".
import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { HttpError, InventoryError, leftovers } from "../../scripts/lib/inventory.mjs";

const SUFFIX = "a1b2c3d4";

const [SERVICES, CONFIG, SECRET, KV, DOMAINS] = ["/service?page=1&per_page=100", "/resources/stores/config", "/resources/stores/secret?limit=200",
  "/resources/stores/kv?limit=100", "/domain-management/v1/domains?limit=100"];
const LISTINGS = [SERVICES, CONFIG, SECRET, KV, DOMAINS];

/** An API stand-in: path → body (an Error is thrown); unknown paths fail like curl -f, except empty later service pages. */
function api(routes = {}) {
  const seen = [];
  const table = { [CONFIG]: [], [SECRET]: { data: [], meta: { next_cursor: null } }, [KV]: { data: [], meta: { next_cursor: null } }, [DOMAINS]: { data: [], meta: {} }, ...routes };
  const get = async path => {
    seen.push(path);
    if (path.startsWith("/service?") && !(path in table)) return [];
    if (!(path in table)) throw new Error(`HTTP 404 ${path}`);
    if (table[path] instanceof Error) throw table[path];
    return table[path];
  };
  return { get, seen };
}

const services = n => Array.from({ length: n }, (_, i) => ({ id: `s${i}`, name: `other-${i}` }));

describe("teardown's account inventory", () => {
  test("a clean account: nothing left, after reading every listing", async () => {
    const { get, seen } = api();
    assert.deepEqual(await leftovers(SUFFIX, get), []);
    assert.deepEqual(seen, LISTINGS);
  });

  test("unavailable listings (null answers, or any one failed request) are a failure, not an empty account", async () => {
    await assert.rejects(leftovers(SUFFIX, api(Object.fromEntries(LISTINGS.map(p => [p, null]))).get), InventoryError);
    for (const path of LISTINGS) await assert.rejects(leftovers(SUFFIX, api({ [path]: new Error("HTTP 503") }).get), /HTTP 503/, path);
  });

  test("a store or domain listing refused with 403 is empty when Terraform never made that kind; any other refusal fails", async () => {
    const notes = [];
    const refused = new HttpError("/resources/stores/kv: the request failed (curl: (22) The requested URL returned error: 403)", 403);
    assert.deepEqual(await leftovers(SUFFIX, api({ [KV]: refused }).get, { created: ["fastly_configstore", "fastly_secretstore"], note: n => notes.push(n) }), []);
    assert.match(notes.join(), /KV stores: refused with 403, and Terraform never created one: the account doesn't have the product/);
    await assert.rejects(leftovers(SUFFIX, api({ [KV]: refused }).get, { created: ["fastly_kvstore"] }), /returned error: 403/, "the account has it: a failure");
    await assert.rejects(leftovers(SUFFIX, api({ [SERVICES]: refused }).get), /returned error: 403/, "services are no product to lack");
    await assert.rejects(leftovers(SUFFIX, api({ [KV]: new HttpError("HTTP 503", 503) }).get), /HTTP 503/);
    await assert.rejects(leftovers(SUFFIX, api({ [KV]: { data: "x" } }).get), /KV stores: the answer has no data array/);
  });

  test("malformed answers fail the inventory", async () => {
    for (const [path, body, error] of [[SERVICES, { data: [] }, /services: the answer isn't an array/], [SECRET, [], /secret stores: the answer has no data array/],
      [CONFIG, [{ id: "x" }], /config store: an entry without a name/], [DOMAINS, { data: [], meta: { next_cursor: 7 } }, /malformed next_cursor/]]) {
      await assert.rejects(leftovers(SUFFIX, api({ [path]: body }).get), error);
    }
  });

  test("a leftover is found on a later page, behind a cursor, or in the KV stores", async () => {
    for (const [routes, expected] of [
      [{ [SERVICES]: services(100), "/service?page=2&per_page=100": [...services(3), { id: "mine", name: `dnsid-edge-${SUFFIX}` }] }, [`service dnsid-edge-${SUFFIX}`]],
      [{ [SECRET]: { data: [{ name: "x" }], meta: { next_cursor: "c2" } }, [`${SECRET}&cursor=c2`]: { data: [{ name: `dnsid-edge-secrets-${SUFFIX}` }], meta: { next_cursor: "" } },
        [DOMAINS]: { data: [], meta: { next_cursor: "d2" } }, [`${DOMAINS}&cursor=d2`]: { data: [{ fqdn: `dnsid-edge-${SUFFIX}.edgecompute.app` }], meta: {} } },
      [`domain dnsid-edge-${SUFFIX}.edgecompute.app`, `secret store dnsid-edge-secrets-${SUFFIX}`]],
      [{ [KV]: { data: [{ name: `dnsid-edge-evidence-${SUFFIX}` }], meta: {} } }, [`KV store dnsid-edge-evidence-${SUFFIX}`]]
    ]) {
      const { get, seen } = api(routes);
      assert.deepEqual((await leftovers(SUFFIX, get)).sort(), expected);
      for (const path of Object.keys(routes)) assert.ok(seen.includes(path), `${path} was read`);
    }
  });

  test("a cursor that never ends fails the inventory", async () => {
    let n = 0;
    const { get } = api();
    const looping = async path => path.startsWith("/resources/stores/secret") ? { data: [], meta: { next_cursor: `c${++n}` } } : get(path);
    await assert.rejects(leftovers(SUFFIX, looping), /more than 200 pages/);
  });

  test("a missing or malformed suffix is refused", async () => {
    for (const suffix of ["", "dnsid"]) await assert.rejects(leftovers(suffix, api().get), /not a deployment suffix/);
  });
});
