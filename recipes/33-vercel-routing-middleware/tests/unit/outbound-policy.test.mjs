// ADD-11: the SDK's default transports, exactly as the deployed verifier uses
// them (no injected fetcher, no private-address exception), refuse internal
// destinations before connecting. No network: an in-process DNS stub answers
// the names, and a local listener counts every connection that reaches it.
// The stub is reached through `dnsServer`, which only changes who answers DNS.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import dgram from "node:dgram";
import fs from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { fetchJson } from "@dnsid-ai/transport";
import { createDefaultC2spBoundedResourceFetcher } from "@dnsid-ai/log-c2sp-tlog";

// name → [A or AAAA answers]
const ANSWERS = {
  "ten.dnsid-edge-fixture.net": ["10.0.0.1"],
  "cgn.dnsid-edge-fixture.net": ["100.64.0.1"],
  "ula.dnsid-edge-fixture.net": ["fd00::1"],
  "mapped.dnsid-edge-fixture.net": ["::ffff:127.0.0.1"],
  "loopback.dnsid-edge-fixture.net": ["127.0.0.1"],
  "mixed.dnsid-edge-fixture.net": ["93.184.215.14", "127.0.0.1"],
  "redirector.dnsid-edge-fixture.net": ["127.0.0.1"]
};

function dnsAnswer(query) {
  let offset = 12;
  const labels = [];
  while (query[offset] !== 0) { labels.push(query.subarray(offset + 1, offset + 1 + query[offset]).toString()); offset += query[offset] + 1; }
  const type = query.readUInt16BE(offset + 1);
  const question = query.subarray(12, offset + 5);
  const records = (ANSWERS[labels.join(".").toLowerCase()] ?? [])
    .filter(address => (type === 28) === net.isIPv6(address))
    .map(address => {
      const data = net.isIPv6(address) ? ipv6Bytes(address) : Buffer.from(address.split(".").map(Number));
      const head = Buffer.alloc(12);
      head.writeUInt16BE(0xc00c, 0); head.writeUInt16BE(type, 2); head.writeUInt16BE(1, 4); head.writeUInt32BE(60, 6); head.writeUInt16BE(data.length, 10);
      return Buffer.concat([head, data]);
    });
  const header = Buffer.from(query.subarray(0, 12));
  header.writeUInt16BE(0x8180, 2); header.writeUInt16BE(1, 4); header.writeUInt16BE(records.length, 6); header.writeUInt32BE(0, 8);
  return Buffer.concat([header, question, ...records]);
}

const V6 = {
  "fd00::1": [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
  "::ffff:127.0.0.1": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]
};
const ipv6Bytes = address => Buffer.from(V6[address]);

let dns, listener, redirector, dnsServer, port, redirectPort, caBundlePath, connections = 0, redirects = 0;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "outbound-"));

before(async () => {
  dns = dgram.createSocket("udp4").on("message", (msg, peer) => dns.send(dnsAnswer(msg), peer.port, peer.address));
  await new Promise(resolve => dns.bind(0, "127.0.0.1", resolve));
  dnsServer = `127.0.0.1:${dns.address().port}`;

  listener = net.createServer(socket => { connections++; socket.destroy(); });
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  port = listener.address().port;

  // An HTTPS server that redirects to an unsafe name (its own name is allowed
  // to be private only so the first hop can be reached at all).
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
    "-subj", "/CN=redirector.dnsid-edge-fixture.net", "-addext", "subjectAltName=DNS:redirector.dnsid-edge-fixture.net",
    "-keyout", path.join(tmp, "key.pem"), "-out", path.join(tmp, "cert.pem")], { stdio: "ignore" });
  caBundlePath = path.join(tmp, "cert.pem");
  redirector = https.createServer({ key: fs.readFileSync(path.join(tmp, "key.pem")), cert: fs.readFileSync(caBundlePath) }, (req, res) => {
    redirects++;
    res.writeHead(302, { location: `https://ten.dnsid-edge-fixture.net:${port}/` }).end();
  });
  await new Promise(resolve => redirector.listen(0, "127.0.0.1", resolve));
  redirectPort = redirector.address().port;
});

after(() => {
  dns.close(); listener.close(); redirector.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const refused = async (fetch, url) => {
  const before = connections;
  const error = await fetch(url).then(() => null, e => e);
  const reasons = e => e ? `${e.message} ${reasons(e.cause)}` : "";
  assert.match(reasons(error), /unsafe|only HTTPS|absolute HTTPS|redirects are not allowed/, `${url} must be refused by policy`);
  assert.equal(connections, before, `${url} must not be connected to`);
};

test("ADD-11: identity and key fetches (fetchJson) refuse private, loopback, link-local, CGN and mapped addresses", async () => {
  const fetch = url => fetchJson(url, { dnsServer });
  for (const url of [
    `https://127.0.0.1:${port}/`, `https://[::1]:${port}/`, `https://169.254.169.254:${port}/latest/meta-data`,
    `https://[::ffff:127.0.0.1]:${port}/`, `http://loopback.dnsid-edge-fixture.net:${port}/`,
    ...Object.keys(ANSWERS).filter(name => !name.startsWith("redirector")).map(name => `https://${name}:${port}/`)
  ]) await refused(fetch, url);
});

test("ADD-11: log fetches (the managed registry's default C2SP fetcher) refuse the same destinations", async () => {
  const fetcher = createDefaultC2spBoundedResourceFetcher({ dnsServer });
  const fetch = url => fetcher.fetchBounded(url, 4096, { timeoutMs: 2000 });
  for (const url of [`https://127.0.0.1:${port}/`, `https://169.254.169.254:${port}/`, `http://ten.dnsid-edge-fixture.net:${port}/`,
    ...Object.keys(ANSWERS).filter(name => !name.startsWith("redirector")).map(name => `https://${name}:${port}/`)
  ]) await refused(fetch, url);
});

test("ADD-11: a redirect to an unsafe name is refused by fetchJson and not followed by the C2SP fetcher", async () => {
  const transport = { dnsServer, caBundlePath, privateAddressHosts: ["redirector.dnsid-edge-fixture.net"] };
  const url = `https://redirector.dnsid-edge-fixture.net:${redirectPort}/`;
  await refused(target => fetchJson(target, transport), url);
  await refused(target => createDefaultC2spBoundedResourceFetcher(transport).fetchBounded(target, 4096, { timeoutMs: 2000 }), url);
  assert.equal(redirects, 2, "the first hop was reached both times");
});
