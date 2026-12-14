// Replays the recorded public evidence of a hosted DNSid identity (tests/recordings/hosted-evidence.json) as a fake
// Fastly platform. The recording was taken through the verifier's own transport from the public partners log and the
// hosted identity's own hosts, at its captured_at. Evidence fetches must go through a dynamic backend bound to the
// address the recording validated; `mutate` changes responses per URL. full-scan-evidence.json.gz is the same identity
// recorded with the stream bundle withheld (the full-scan test build): the log's checkpoint and entry tiles.
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";

export const recording = JSON.parse(readFileSync(new URL("../recordings/hosted-evidence.json", import.meta.url), "utf8"));
export const fullScanRecording = JSON.parse(gunzipSync(readFileSync(new URL("../recordings/full-scan-evidence.json.gz", import.meta.url))).toString("utf8"));
export const CAPTURED_AT = Date.parse(recording.captured_at);
export const FRESHNESS = Date.parse(recording.freshness_time);

export function urlOf(fragment) {
  const url = Object.keys(recording.responses).find(u => u.includes(fragment));
  if (!url) throw new Error(`no recorded response for ${fragment}`);
  return url;
}

export function bodyOf(fragment) {
  return Buffer.from(recording.responses[urlOf(fragment)].body, "base64");
}

/** Changes one signature byte of a checkpoint's line for `signer` ("log", or "witness" for its cosignature). */
export const forgeCheckpointLine = signer => body => {
  const lines = body.toString("utf8").split("\n");
  const i = lines.findIndex(l => l.startsWith(`— ${signer}.`));
  const [dash, name, value] = lines[i].split(" ");
  const bytes = Buffer.from(value, "base64");
  bytes[bytes.length - 3] ^= 0x40;
  lines[i] = [dash, name, bytes.toString("base64")].join(" ");
  return lines.join("\n");
};

export function replayPlatform({ mutate = {}, backendError, from = recording } = {}) {
  const calls = { fetches: [], backends: [] };
  class Backend {
    constructor(config) {
      if (backendError) throw backendError;
      this.config = config;
      calls.backends.push(config);
    }
  }
  class CacheOverride {
    constructor(mode) { this.mode = mode; }
  }
  async function fetch(url, init) {
    calls.fetches.push({ url, backend: init.backend });
    const recorded = from.responses[url];
    if (typeof init.backend === "object") {
      if (!recorded || init.backend.config.target !== recorded.backend.target) {
        throw new Error(`connection to ${init.backend.config.target} for ${url} isn't the validated address`);
      }
    }
    for (const [fragment, change] of Object.entries(mutate)) {
      if (url.includes(fragment)) {
        const out = await change(recorded ? Buffer.from(recorded.body, "base64") : null, url);
        if (out instanceof Response) return out;
        if (out instanceof Error) throw out;
        return new Response(out, { status: 200, headers: recorded?.headers ?? {} });
      }
    }
    if (!recorded) return new Response("not recorded", { status: 404 });
    return new Response(Buffer.from(recorded.body, "base64"), { status: recorded.status, headers: recorded.headers });
  }
  return { platform: { fetch, Backend, CacheOverride }, calls };
}

/** A DoH JSON answer body for an A query, as a Buffer. */
export function aAnswer(name, addresses) {
  return Buffer.from(JSON.stringify({ Status: 0, AD: false, Answer: addresses.map(a => ({ name, type: 1, TTL: 60, data: a })) }));
}
