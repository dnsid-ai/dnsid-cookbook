// The diagnostic's connection-bound client (bound-fetch.mjs): it connects to the validated address whatever the name
// resolves to, checks the certificate against the name, and follows no redirect.
//   node --test tests/unit/bound-fetch.test.mjs     (needs OpenSSL, not LibreSSL; binds only 127.0.0.1, so it runs on macOS too)
// The throwaway CA and certificates are made in a temporary folder, removed when the tests end.
import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import dns from "node:dns";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import https from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";

import { boundFetch, boundPlatform, parseTarget } from "../../scripts/bound-fetch.mjs";

const dir = mkdtempSync(path.join(tmpdir(), "bound-fetch-"));
const servers = [];
const hits = { validated: 0, other: 0 };
let ca;
let port;

function certificates(hosts) {
  const run = args => execFileSync("openssl", args, { stdio: ["ignore", "ignore", "pipe"] });
  run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=bound-fetch test CA",
    "-keyout", path.join(dir, "ca.key"), "-out", path.join(dir, "ca.pem"), "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"]);
  const leaves = {};
  for (const host of hosts) {
    const base = path.join(dir, host);
    writeFileSync(`${base}.ext`, `subjectAltName=DNS:${host}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`);
    run(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", `/CN=${host}`, "-keyout", `${base}.key`, "-out", `${base}.csr`]);
    run(["x509", "-req", "-in", `${base}.csr`, "-CA", path.join(dir, "ca.pem"), "-CAkey", path.join(dir, "ca.key"), "-CAcreateserial", "-days", "1", "-extfile", `${base}.ext`, "-out", `${base}.pem`]);
    leaves[host] = { key: readFileSync(`${base}.key`), cert: readFileSync(`${base}.pem`) };
  }
  return { ca: readFileSync(path.join(dir, "ca.pem"), "utf8"), leaves };
}

// A server that can't listen fails the setup with the reason, never leaves it waiting.
const listen = (server, host, p) => new Promise((resolve, reject) => {
  server.once("error", error => reject(new Error(`can't listen on ${host}:${p}: ${error.message}`)));
  server.listen(p, host, () => resolve(server.address().port));
});
const cleanUp = () => {
  for (const s of servers) { s.closeAllConnections?.(); s.close(); }
  rmSync(dir, { recursive: true, force: true });
};
process.once("exit", () => rmSync(dir, { recursive: true, force: true }));

// macOS's system openssl is LibreSSL, which signs these certificates with SHA-1; Node's TLS refuses them. Say so first.
const ssl = execFileSync("openssl", ["version"]).toString().trim();
const libressl = /^LibreSSL/.test(ssl) && `${ssl}: these tests need OpenSSL first on the PATH (LibreSSL signs their certificates with SHA-1, which Node refuses)`;
if (libressl) console.error(libressl);

before(async () => {
  if (libressl) throw new Error(libressl);
  const made = certificates(["evidence.test", "other.test"]);
  ca = made.ca;
  const handler = which => (req, res) => {
    hits[which]++;
    if (req.url === "/redirect") return res.writeHead(302, { location: "https://evidence.test/elsewhere" }).end();
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ served_by: which, host: req.headers.host, sni: req.socket.servername }));
  };
  const validated = https.createServer(made.leaves["evidence.test"], handler("validated"));
  // Where the URL and a second resolver answer for the same name would lead: same name, same certificate, another port.
  const other = https.createServer(made.leaves["evidence.test"], handler("other"));
  const wrongCert = https.createServer(made.leaves["other.test"], handler("validated"));
  servers.push(validated, other, wrongCert);
  port = await listen(validated, "127.0.0.1", 0);
  servers.otherPort = await listen(other, "127.0.0.1", 0);
  servers.wrongCertPort = await listen(wrongCert, "127.0.0.1", 0);
});

after(cleanUp);

const backend = (target, name = "evidence.test") => ({ config: { target, useSSL: true, sniHostname: name, certificateHostname: name, hostOverride: name } });

describe("the diagnostic's connection-bound client", { timeout: 30_000 }, () => {
  test("connects to the validated target even when the URL and the name now lead elsewhere", async () => {
    const original = dns.lookup;
    // Rebinding: every lookup of evidence.test now answers the address the URL's port is served on by the other server.
    dns.lookup = (hostname, options, cb) => (typeof options === "function" ? options : cb)(null, hostname === "evidence.test" ? [{ address: "127.0.0.1", family: 4 }] : [], 4);
    try {
      const before = { ...hits };
      const res = await boundFetch(`https://evidence.test:${servers.otherPort}/doc`, { method: "GET", backend: backend(`127.0.0.1:${port}`) }, { ca });
      const body = await res.json();
      assert.equal(body.served_by, "validated");
      assert.equal(body.host, "evidence.test", "Host is the name");
      assert.equal(body.sni, "evidence.test", "SNI is the name");
      assert.deepEqual([hits.validated - before.validated, hits.other - before.other], [1, 0]);
    } finally {
      dns.lookup = original;
    }
  });

  test("a certificate that isn't for the name is refused", async () => {
    await assert.rejects(boundFetch(`https://evidence.test:${servers.wrongCertPort}/doc`, { backend: backend(`127.0.0.1:${servers.wrongCertPort}`) }, { ca }),
      /altnames|does not match|Hostname\/IP/i);
  });

  test("a certificate from an untrusted issuer is refused", async () => {
    await assert.rejects(boundFetch(`https://evidence.test:${port}/doc`, { backend: backend(`127.0.0.1:${port}`) }), /self-signed|unable to (get|verify)|certificate/i);
  });

  test("a redirect is returned, not followed", async () => {
    const before = hits.validated;
    const res = await boundFetch(`https://evidence.test:${port}/redirect`, { backend: backend(`127.0.0.1:${port}`) }, { ca });
    assert.equal(res.status, 302);
    assert.equal(hits.validated - before, 1, "one request, no second one to the Location");
  });

  test("a URL, SNI or certificate name that disagree, or plain HTTP, is refused before connecting", async () => {
    const before = hits.validated + hits.other;
    await assert.rejects(boundFetch(`https://elsewhere.test:${port}/doc`, { backend: backend(`127.0.0.1:${port}`) }, { ca }), /must agree/);
    await assert.rejects(boundFetch(`https://evidence.test:${port}/doc`, { backend: { config: { ...backend(`127.0.0.1:${port}`).config, useSSL: false } } }, { ca }), /must agree/);
    assert.equal(hits.validated + hits.other, before);
  });

  test("the target must be an address literal, never a name to resolve", () => {
    assert.deepEqual(parseTarget("93.184.215.14:443"), { address: "93.184.215.14", port: 443 });
    assert.deepEqual(parseTarget("[2001:db8::1]:443"), { address: "2001:db8::1", port: 443 });
    assert.throws(() => parseTarget("evidence.test:443"), /isn't an address/);
  });

  test("the platform sends dynamic-backend fetches through the bound client and reports what it connected to", async () => {
    const seen = [];
    const platform = boundPlatform({ ca, onConnect: c => seen.push(c) });
    const b = new platform.Backend(backend(`127.0.0.1:${port}`).config);
    const res = await platform.fetch(`https://evidence.test:${port}/doc`, { method: "GET", backend: b });
    assert.equal((await res.json()).served_by, "validated");
    assert.deepEqual(seen, [{ host: "evidence.test", target: `127.0.0.1:${port}` }]);
  });
});
