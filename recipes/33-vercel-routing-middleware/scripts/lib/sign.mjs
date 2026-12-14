// Client-side RFC 9421 signing with an agent's private key (a JWK file, as the
// Partner Preview Portal or `dnsid` exports it). Signature values and keys are
// returned to the caller and never logged.

import { LocalKeyProvider } from "@dnsid-ai/sdk/node";
import { generateNonce, signHttpMessage } from "@dnsid-ai/http-signatures";

export const DEFAULT_COMPONENTS = Object.freeze(["@method", "@authority", "@target-uri"]);

/**
 * A signer for one key. It signs as any claimed domain, so the tests can claim
 * another identity's keyid or sign as a revoked one (the SDK's identity manager
 * refuses both).
 */
export function keySigner(provider, key) {
  return {
    kid: key.kid,
    sign(request, {
      claimedDomain,
      created = Math.floor(Date.now() / 1000),
      components = DEFAULT_COMPONENTS
    } = {}) {
      return signHttpMessage(request, {
        label: "sig1",
        components: [...components],
        keyId: `${claimedDomain}#${key.kid}`,
        alg: "ed25519",
        created,
        nonce: generateNonce()
      }, provider, key);
    }
  };
}

/** A signer for the private JWK in keyFile. */
export async function keyFileSigner(keyFile) {
  const provider = await LocalKeyProvider.fromFile(keyFile);
  return keySigner(provider, await provider.signingKey());
}
