#!/usr/bin/env node
// Signs one GET or HEAD request as a DNSid agent (RFC 9421, the recipe's own signing library: @method, @authority,
// @target-uri, created, nonce) and sends it once. Run it from the recipe directory after `npm ci` (the recipe ships it as
// scripts/sign-request.mjs, the skill a copy):
//   node scripts/sign-request.mjs --agent <agent-domain> --key-file <private JWK file> \
//     --url <endpoint>/<route> [--method GET|HEAD]
// <endpoint> is `endpoint` in deploy.json, which already starts with https:// (the verifier refuses plain HTTP).
// The URL is signed exactly as given and sent exactly as signed (no redirects followed). Prints the status, who
// answered, the verifier's decision, reason and timing headers, and a 403's `denied_by`/`reason`; never the key, the
// signature, or the response body.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const SHOWN = ["x-dnsid-decision", "x-dnsid-reason", "x-dnsid-elapsed-ms", "x-dnsid-origin-ms", "x-dnsid-backend-requests",
  "x-dnsid-dynamic-backends", "x-dnsid-evidence-age-ms"];

/** Builds the signed request with the recipe's scripts/lib/sign.mjs, loaded from `recipe`. */
export async function signedRequest({ recipe, agent, keyFile, url, method = "GET" }) {
  const { agentSigner, sign } = await import(pathToFileURL(path.join(recipe, "scripts/lib/sign.mjs")).href).catch(error => {
    throw new Error(`can't load scripts/lib/sign.mjs: run it from the recipe directory after npm ci (${error.message})`);
  });
  return sign(await agentSigner(agent, keyFile), url, { method });
}

/** What may be printed about a response: status, the verifier's headers, a 403's denied_by and reason. */
export async function summarize(response) {
  const out = { status: response.status };
  for (const name of SHOWN) if (response.headers.get(name)) out[name] = response.headers.get(name);
  if (response.status === 403) {
    try {
      const body = await response.json();
      Object.assign(out, { denied_by: body.denied_by ?? null, reason: body.reason ?? null });
    } catch {
      out.denied_by = null;
    }
  } else {
    await response.body?.cancel();
  }
  return out;
}

export function checkArgs(argv) {
  const { values } = parseArgs({ args: argv, options: {
    agent: { type: "string" }, "key-file": { type: "string" }, url: { type: "string" }, method: { type: "string", default: "GET" }
  } });
  if (!values.agent || !values["key-file"] || !values.url) throw new Error("--agent, --key-file and --url are required");
  const method = values.method.toUpperCase();
  if (!["GET", "HEAD"].includes(method)) throw new Error("--method is GET or HEAD (the recipe verifies no others)");
  if (new URL(values.url).protocol !== "https:") throw new Error("--url must be https (the verifier refuses plain HTTP)");
  return { agent: values.agent, keyFile: values["key-file"], url: values.url, method };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  let args;
  try {
    args = checkArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`${error.message}\nusage: sign-request.mjs --agent <agent-domain> --key-file <file> --url <endpoint>/<route> [--method GET|HEAD]\n(<endpoint> is deploy.json's endpoint, https:// included)`);
    process.exit(2);
  }
  try {
    const request = await signedRequest({ recipe: process.cwd(), ...args });
    const response = await fetch(request, { redirect: "manual" });
    console.log(JSON.stringify({ agent: args.agent, method: args.method, url: args.url, ...await summarize(response) }, null, 2));
  } catch (error) {
    // fetch reports only "fetch failed"; the cause says what failed (refused, DNS, TLS, timeout).
    const cause = error.cause ? ` (${error.cause.message || error.cause.code})` : "";
    console.error(`sign-request failed: ${error.message}${cause}`);
    process.exit(1);
  }
}
