// A Node stand-in for Fastly's backends that keeps the verifier's connection guarantees, for the read-only diagnostic
// (inspect-identity.mjs). A dynamic backend's `target` is the address the evidence transport validated; this connects to
// exactly that address and never resolves the name again (the socket's lookup refuses every name), sends the name as
// TLS SNI and `Host`, checks the certificate against the name, follows no redirect (a 3xx is returned to the transport,
// which refuses it) and streams the body so the transport's byte caps apply while reading. Static backends (`doh`) are
// configured names, fetched as they are.
import https from "node:https";
import tls from "node:tls";

/** "93.184.215.14:443" or "[2001:db8::1]:443" → { address, port }. */
export function parseTarget(target) {
  const m = /^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/.exec(target) ?? /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(target);
  if (!m) throw new Error(`backend target isn't an address and port: ${target}`);
  return { address: m[1], port: Number(m[2]) };
}

/** GET `url` over TLS to the backend's validated `target`, as the Fastly backend would. Resolves with a Response. */
export function boundFetch(url, init, { request = https.request, ca } = {}) {
  const { config } = init.backend;
  const { address, port } = parseTarget(config.target);
  const parsed = new URL(url);
  const name = config.certificateHostname;
  if (!config.useSSL || parsed.protocol !== "https:" || parsed.hostname !== name || config.sniHostname !== name) {
    return Promise.reject(new Error("bound fetch: the URL, SNI and certificate names must agree, over TLS"));
  }
  return new Promise((resolve, reject) => {
    const req = request({
      host: address,
      port,
      method: init.method ?? "GET",
      path: `${parsed.pathname}${parsed.search}`,
      headers: { ...Object.fromEntries(new Headers(init.headers ?? {})), host: config.hostOverride ?? name },
      servername: name,
      minVersion: "TLSv1.2",
      ...(ca || config.caCertificate ? { ca: ca ?? config.caCertificate } : {}),
      // The address is a literal, so Node never resolves it; any lookup at all would be a second resolution: refused.
      lookup: (hostname, _options, cb) => cb(new Error(`bound fetch: refusing to resolve ${hostname}`)),
      checkServerIdentity: (_host, cert) => tls.checkServerIdentity(name, cert),
      agent: false,
      timeout: config.firstByteTimeout ?? 10_000
    }, res => {
      res.pause();
      const headers = new Headers();
      for (const [k, v] of Object.entries(res.headers)) for (const value of [v].flat()) headers.append(k, value);
      const body = new ReadableStream({
        start(controller) {
          res.on("data", chunk => controller.enqueue(new Uint8Array(chunk)));
          res.on("end", () => controller.close());
          res.on("error", error => controller.error(error));
          res.resume();
        },
        cancel() { res.destroy(); }
      });
      const nullBody = res.statusCode === 204 || res.statusCode === 304 || init.method === "HEAD";
      resolve(new Response(nullBody ? null : body, { status: res.statusCode, headers }));
    });
    req.on("timeout", () => req.destroy(new Error("bound fetch: timed out")));
    req.on("error", reject);
    req.end();
  });
}

/** The platform the evidence transport is given: Backend records its config; fetch is bound for dynamic backends. */
export function boundPlatform({ request, ca, onConnect } = {}) {
  class Backend {
    constructor(config) { this.config = config; this.name = config.name; }
  }
  return {
    Backend,
    CacheOverride: class { constructor(mode) { this.mode = mode; } },
    fetch(url, init = {}) {
      if (typeof init.backend === "object") {
        onConnect?.({ host: new URL(url).hostname, target: init.backend.config.target });
        return boundFetch(url, init, { request, ca });
      }
      return fetch(url, { method: init.method, headers: init.headers, redirect: "manual" });
    }
  };
}
