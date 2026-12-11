// Preloaded (--import) into test subprocesses by tests/unit/scripts.test.mjs: names under .test resolve to 127.0.0.1,
// so the runner's fetch, TLS and HTTP/2 clients reach the local stand-in deployment by its hostnames.
import dns from "node:dns";

const lookup = dns.lookup;
dns.lookup = function lookupTest(host, options, callback) {
  if (typeof options === "function") {
    callback = options;
    options = {};
  }
  if (typeof host === "string" && /\.test$/.test(host)) {
    return options?.all ? callback(null, [{ address: "127.0.0.1", family: 4 }]) : callback(null, "127.0.0.1", 4);
  }
  return lookup.call(this, host, options, callback);
};
