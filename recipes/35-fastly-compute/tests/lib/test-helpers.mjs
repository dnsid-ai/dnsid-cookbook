// Shared offline helpers for unit tests (temp directories, loopback ports, and throwaway self-signed TLS certs).
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

export function tempDir() {
  return mkdtempSync(path.join(os.tmpdir(), "dnsid-edge-test-"));
}

export async function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

/** A throwaway CA and one leaf certificate per hostname, made with openssl. */
export function makeCertificates(dir, hosts) {
  const run = args => execFileSync("openssl", args, { stdio: ["ignore", "ignore", "pipe"] });
  run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", "/CN=dnsid-edge local test CA",
    "-keyout", path.join(dir, "ca.key"), "-out", path.join(dir, "ca.pem"), "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"]);
  const leaves = {};
  for (const host of hosts) {
    const base = path.join(dir, host);
    writeFileSync(`${base}.ext`, `subjectAltName=DNS:${host}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`);
    run(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", `/CN=${host}`, "-keyout", `${base}.key`, "-out", `${base}.csr`]);
    run(["x509", "-req", "-in", `${base}.csr`, "-CA", path.join(dir, "ca.pem"), "-CAkey", path.join(dir, "ca.key"), "-CAcreateserial", "-days", "2", "-extfile", `${base}.ext`, "-out", `${base}.pem`]);
    leaves[host] = { key: readFileSync(`${base}.key`), cert: readFileSync(`${base}.pem`) };
  }
  return { caFile: path.join(dir, "ca.pem"), leaves };
}
