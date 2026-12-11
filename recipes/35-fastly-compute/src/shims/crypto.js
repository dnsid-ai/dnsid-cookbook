// Build-time alias for Node's `crypto` module, which @dnsid-ai/log-c2sp-tlog 0.37.0 imports for SHA-256 and
// synchronous Ed25519 verification. Fastly Compute has no Node built-ins, so exactly the calls the package makes are
// implemented here, on @noble/hashes and @noble/curves; anything else throws. The global Web Crypto (`crypto.subtle`)
// is untouched.
//
// Ed25519 in pure JavaScript costs about 9 ms of CPU per verification in the Compute runtime, and Fastly allows 50 ms
// per execution. So `verify` first consults a per-request table of results that the verifier filled beforehand with
// the platform's Web Crypto (see ../verifier/prewarm.js). The table only ever holds real verification results for the
// exact key, message and signature bytes; anything not in it is verified here, synchronously. One verification holds
// the hooks at a time (prewarm.js hands out the turn), and any state but the two expected ones refuses the request.
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { Buffer } from "buffer";

const ED25519_SPKI_PREFIX = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

/**
 * The hooks of the verification that holds the turn (see prewarm.js): which verification, of which generation, and
 * which pass, with the rehearsal's recorder or the authoritative pass's table, never both. `generation` moves on with
 * each turn handed out and each abandoned. `orphans` counts passes still running after their turn ended at their
 * deadline, until they end or are abandoned: while any is, no answer is given to anyone holding the turn.
 */
export const ed25519Hooks = {
  /** @type {{ id: number, generation: number, pass: string, record: Function | null, results: Map<string, boolean> | null, violation: string | null } | null} */
  turn: null,
  generation: 0,
  orphans: 0,
  stats: { verifications: 0, fromTable: 0, inJavaScript: 0 }
};

/** What is wrong with the turn's state, or null when it is a rehearsal with its recorder or a pass with its table. */
function turnProblem(turn) {
  if (turn.generation !== ed25519Hooks.generation) return `verification ${turn.id}'s turn is of generation ${turn.generation}, not the current ${ed25519Hooks.generation}`;
  if (ed25519Hooks.orphans > 0) return "a verification that no longer holds the turn is still running";
  if (turn.record && turn.results) return "a recorder and a table are both installed";
  if (turn.pass === "rehearsal" && turn.record) return null;
  if (turn.pass === "authoritative" && turn.results) return null;
  return `no answer is expected in verification ${turn.id}'s ${turn.pass} state`;
}

function bytesOf(data, encoding) {
  if (typeof data === "string") return Buffer.from(data, encoding ?? "utf8");
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  throw new TypeError("crypto shim: unsupported data type");
}

/** `createHash("sha256")` with `update(data[, encoding])` and `digest([encoding])`. */
export function createHash(algorithm) {
  if (String(algorithm).toLowerCase() !== "sha256") {
    throw new Error(`crypto shim: unsupported hash algorithm ${algorithm}`);
  }
  const hash = sha256.create();
  let done = false;
  return {
    update(data, encoding) {
      if (done) throw new Error("crypto shim: digest already called");
      hash.update(bytesOf(data, encoding));
      return this;
    },
    digest(encoding) {
      if (done) throw new Error("crypto shim: digest already called");
      done = true;
      const out = Buffer.from(hash.digest());
      return encoding ? out.toString(encoding) : out;
    }
  };
}

/** `createPublicKey({ key, format: "der", type: "spki" })` for a raw Ed25519 SubjectPublicKeyInfo only. */
export function createPublicKey(options) {
  if (!options || options.format !== "der" || options.type !== "spki") {
    throw new Error("crypto shim: only DER SPKI public keys are supported");
  }
  const der = bytesOf(options.key);
  if (der.length !== ED25519_SPKI_PREFIX.length + 32 ||
      !ED25519_SPKI_PREFIX.every((byte, i) => der[i] === byte)) {
    throw new Error("crypto shim: only Ed25519 SPKI public keys are supported");
  }
  return Object.freeze({ type: "public", asymmetricKeyType: "ed25519", raw: Uint8Array.from(der.subarray(12)) });
}

export function tableKey(key, message, signature) {
  return `${Buffer.from(key).toString("hex")}.${Buffer.from(signature).toString("hex")}.${Buffer.from(message).toString("base64")}`;
}

/** `verify(null, message, publicKey, signature)` for Ed25519 keys made by createPublicKey. */
export function verify(algorithm, data, key, signature) {
  if (algorithm !== null && algorithm !== undefined) {
    throw new Error("crypto shim: Ed25519 verification takes a null algorithm");
  }
  if (!key || key.asymmetricKeyType !== "ed25519" || !(key.raw instanceof Uint8Array)) {
    throw new Error("crypto shim: verify needs an Ed25519 key from createPublicKey");
  }
  const message = Uint8Array.from(bytesOf(data));
  const sig = Uint8Array.from(bytesOf(signature));
  ed25519Hooks.stats.verifications++;
  const turn = ed25519Hooks.turn;
  if (turn) {
    const problem = turnProblem(turn);
    if (problem) {
      turn.violation ??= problem;   // prewarm.js refuses the verification, whatever the log package makes of the throw
      throw new Error(`crypto shim: ${problem}`);
    }
    if (turn.pass === "rehearsal") return turn.record(key.raw, message, sig);
    const known = turn.results.get(tableKey(key.raw, message, sig));
    if (known !== undefined) {
      ed25519Hooks.stats.fromTable++;
      return known;
    }
  }
  ed25519Hooks.stats.inJavaScript++;
  if (sig.length !== 64) return false;
  try {
    return ed25519.verify(sig, message, key.raw, { zip215: false });
  } catch {
    return false;
  }
}

function unsupported(name) {
  return () => {
    throw new Error(`crypto shim: ${name} is not available on Fastly Compute`);
  };
}

export const randomInt = unsupported("randomInt");
export const createPrivateKey = unsupported("createPrivateKey");
export const sign = unsupported("sign");
export const randomBytes = unsupported("randomBytes");

export default { createHash, createPublicKey, verify, randomInt, createPrivateKey, sign, randomBytes };
