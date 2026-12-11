#!/usr/bin/env node
// Teardown's account check: lists every service, Config Store, Secret Store, KV Store and domain in the account,
// following every page, and names what carries the deployment's suffix. An inventory it can't complete is a failure,
// never "nothing left": a request that fails, an answer that isn't the documented shape, or a listing that doesn't end.
// One refusal is an answer: a store or domain listing refused with 403 on an account without that product (KV Store
// without Compute) means none can exist there, so it counts as empty, and says so, unless the deployment's Terraform
// state recorded creating that kind of resource (then the account has the product and the 403 is a failure).
//   services       GET /service?page=N&per_page=100            a JSON array; the last page is shorter than per_page
//   config stores  GET /resources/stores/config                a JSON array; the API documents no paging
//   secret stores  GET /resources/stores/secret?limit=200      {data: [...], meta: {next_cursor}}
//   KV stores      GET /resources/stores/kv?limit=100          {data: [...], meta: {next_cursor}}
//   domains        GET /domain-management/v1/domains?limit=100 {data: [...], meta: {next_cursor}}
// node scripts/lib/inventory.mjs <suffix> [<Terraform resource type created>...]
//   (FASTLY_API_TOKEN in the environment; requests go through curl)
// Exit 0: nothing left. Exit 1: leftovers, one per line on stdout. Exit 2: the inventory couldn't be completed.
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const MAX_PAGES = 200;
const SERVICES_PER_PAGE = 100;

export class InventoryError extends Error {}

/** A request refused with an HTTP status. */
export class HttpError extends InventoryError {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

/** Every page of a cursor-paged listing (`{data, meta: {next_cursor}}`). */
async function cursorPages(get, base, what) {
  const items = [];
  let cursor = "";
  for (let page = 0; page < MAX_PAGES; page++) {
    const body = await get(cursor ? `${base}&cursor=${encodeURIComponent(cursor)}` : base);
    if (!body || !Array.isArray(body.data)) throw new InventoryError(`${what}: the answer has no data array`);
    items.push(...body.data);
    const next = body.meta?.next_cursor;
    if (next === undefined || next === null || next === "") return items;
    if (typeof next !== "string" || next === cursor) throw new InventoryError(`${what}: malformed next_cursor`);
    cursor = next;
  }
  throw new InventoryError(`${what}: more than ${MAX_PAGES} pages`);
}

/**
 * The account's resources that carry `suffix`. `get(path)` resolves with the parsed JSON body of a successful request
 * and rejects on any failure (an HttpError when the API answered with an error status). `created` holds the Terraform
 * resource types the deployment made; `note` hears each listing counted as empty after a 403.
 */
export async function leftovers(suffix, get, { created = [], note = () => {} } = {}) {
  if (!/^[0-9a-f]{8}$/.test(suffix ?? "")) throw new InventoryError(`not a deployment suffix: ${suffix}`);
  const services = [];
  for (let page = 1; ; page++) {
    if (page > MAX_PAGES) throw new InventoryError(`services: more than ${MAX_PAGES} pages`);
    const body = await get(`/service?page=${page}&per_page=${SERVICES_PER_PAGE}`);
    if (!Array.isArray(body)) throw new InventoryError("services: the answer isn't an array");
    services.push(...body);
    if (body.length < SERVICES_PER_PAGE) break;
  }
  // A product listing refused with 403, where the deployment never created that kind: the account doesn't have it.
  const product = (what, type, list) => list().catch(error => {
    if (!(error instanceof HttpError && error.status === 403) || created.includes(type)) throw error;
    note(`${what}: refused with 403, and Terraform never created one: the account doesn't have the product, counted as none`);
    return [];
  });
  const config = await product("config stores", "fastly_configstore", async () => {
    const body = await get("/resources/stores/config");
    if (!Array.isArray(body)) throw new InventoryError("config stores: the answer isn't an array");
    return body;
  });
  const secret = await product("secret stores", "fastly_secretstore", () => cursorPages(get, "/resources/stores/secret?limit=200", "secret stores"));
  const kv = await product("KV stores", "fastly_kvstore", () => cursorPages(get, "/resources/stores/kv?limit=100", "KV stores"));
  const domains = await product("domains", "fastly_domain", () => cursorPages(get, "/domain-management/v1/domains?limit=100", "domains"));

  const named = (list, kind, field) => list.map(item => {
    const value = item?.[field];
    if (typeof value !== "string") throw new InventoryError(`${kind}: an entry without a ${field}`);
    return `${kind} ${value}`;
  });
  return [
    ...named(services, "service", "name"),
    ...named(config, "config store", "name"),
    ...named(secret, "secret store", "name"),
    ...named(kv, "KV store", "name"),
    ...named(domains, "domain", "fqdn")
  ].filter(name => name.includes(suffix));
}

/** A request through curl: -f fails on any HTTP error status. The token goes on stdin (-K -), never on the command line. */
function curl(method, path) {
  const out = execFileSync("curl", ["-fsS", "-K", "-", ...(method === "GET" ? [] : ["-X", method]), "-H", "Accept: application/json", `https://api.fastly.com${path}`], {
    input: `header = "Fastly-Key: ${process.env.FASTLY_API_TOKEN}"\n`, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"]
  });
  try {
    return JSON.parse(out);
  } catch {
    throw new InventoryError(`${path.split("?")[0]}: the answer isn't JSON`);
  }
}

/** A Fastly API call (GET, or a PUT without a body): the parsed body, or an HttpError (with the status, when the API answered one). */
export async function apiRequest(method, path) {
  try {
    return curl(method, path);
  } catch (error) {
    if (error instanceof InventoryError) throw error;
    const detail = String(error.stderr ?? error.message).trim().split("\n")[0];
    // curl -f reports an HTTP error status as "The requested URL returned error: <status>".
    const status = Number(/returned error: (\d{3})/.exec(detail)?.[1]) || undefined;
    throw new HttpError(`${path.split("?")[0]}: the request failed (${detail})`, status);
  }
}

export const apiGet = path => apiRequest("GET", path);

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  try {
    const left = await leftovers(process.argv[2], apiGet, { created: process.argv.slice(3), note: line => console.error(line) });
    if (left.length) {
      process.stdout.write(`${left.join("\n")}\n`);
      process.exit(1);
    }
  } catch (error) {
    console.error(`inventory incomplete: ${error.message}`);
    process.exit(2);
  }
}
