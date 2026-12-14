// RFC 9421 request signing for the live tests, the canary and the demo: an agent's key as the Partner Preview Portal
// exports it (one private JWK file), or a freshly generated key for the negative cases. Signature values are returned
// to the caller and never printed.
import { LocalKeyProvider } from "@dnsid-ai/sdk/node";
import { generateNonce, signHttpMessage } from "@dnsid-ai/http-signatures";

export const COMPONENTS = Object.freeze(["@method", "@authority", "@target-uri"]);

/** Loads an agent's private key file. The domain is the agent's DNSid identity (its FQDN). */
export async function agentSigner(domain, keyFile) {
  const provider = await LocalKeyProvider.fromFile(keyFile);
  return { domain, provider, key: await provider.signingKey() };
}

/** A new Ed25519 key that belongs to no identity, for requests that must be refused. */
export async function throwawaySigner(domain) {
  const provider = await LocalKeyProvider.generate("EdDSA");
  return { domain, provider, key: await provider.signingKey() };
}

/**
 * Signs a request. `claim` puts another identity in the keyid; `created` moves the signature time; `label` names the
 * signature (two labels make two signatures).
 */
export async function sign(signer, url, { method = "GET", headers = {}, claim, created, components = COMPONENTS, label = "sig1" } = {}) {
  const request = new Request(url, { method, headers });
  return signHttpMessage(request, {
    label,
    components: [...components],
    keyId: `${claim ?? signer.domain}#${signer.key.kid}`,
    alg: "ed25519",
    created: created ?? Math.floor(Date.now() / 1000),
    nonce: generateNonce()
  }, signer.provider, signer.key);
}
