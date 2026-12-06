// What a deploy uploads, and one hash of it. The upload is what .vercelignore lets
// through (its `!name` lines); the hash covers each such file's path and content.
// infra/vercel.mjs records it with the deployment; the demo's preflight compares it
// with the files in the checkout, so a call isn't presented from code that changed.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

function filesUnder(root, rel) {
  const full = path.join(root, rel);
  if (!fs.existsSync(full)) return [];
  if (!fs.statSync(full).isDirectory()) return [rel];
  return fs.readdirSync(full).flatMap(name => filesUnder(root, path.posix.join(rel, name)));
}

/** The files a deploy uploads, relative to `root`, sorted. */
export function uploadFiles(root) {
  const allowed = fs.readFileSync(path.join(root, ".vercelignore"), "utf8").split("\n")
    .map(line => line.trim()).filter(line => line.startsWith("!")).map(line => line.slice(1).replace(/^\/|\/$/g, ""));
  return [...new Set(allowed.flatMap(rel => filesUnder(root, rel)))].sort();
}

/** sha256 over every uploaded file's path and sha256, in order: "sha256:<hex>". */
export function uploadHash(root) {
  const hash = crypto.createHash("sha256");
  for (const rel of uploadFiles(root)) {
    hash.update(`${rel}\0${crypto.createHash("sha256").update(fs.readFileSync(path.join(root, rel))).digest("hex")}\n`);
  }
  return `sha256:${hash.digest("hex")}`;
}
