// Demo Bank's Fastly Compute entry point. Its event records go to a KV Store (`dnsid_edge_evidence`): durable until
// their one-hour TTL and the same from every Fastly location (eventually consistent), so a test run reads back what
// any location recorded. Nothing else is stored.
import { env } from "fastly:env";
import { KVStore } from "fastly:kv-store";
import { SecretStore } from "fastly:secret-store";

import { handleBankRequest } from "./bank.js";
import { SECRET_STORE } from "../shared/origin-contract.js";

const EVIDENCE_STORE = "dnsid_edge_evidence";
const EVENT_TTL_S = 3600;

const events = {
  async record(kind, testId, value) {
    // The first record for a test ID is kept (mode "add"): a test ID names one request.
    try {
      await new KVStore(EVIDENCE_STORE).put(`${kind}/${testId}`, JSON.stringify(value), { ttl: EVENT_TTL_S, mode: "add" });
    } catch (error) {
      // "add" refuses a key that exists: the first record stands. Anything else is a failed record.
      if (await new KVStore(EVIDENCE_STORE).get(`${kind}/${testId}`)) return;
      throw error;
    }
  },
  async read(kind, testId) {
    const entry = await new KVStore(EVIDENCE_STORE).get(`${kind}/${testId}`);
    return entry ? JSON.parse(await entry.text()) : null;
  }
};

addEventListener("fetch", event => event.respondWith(handleBankRequest(event.request, {
  async readSecret(key) {
    const entry = await new SecretStore(SECRET_STORE).get(key);
    return entry ? entry.plaintext() : null;
  },
  events,
  serviceVersion: env("FASTLY_SERVICE_VERSION")
})));
