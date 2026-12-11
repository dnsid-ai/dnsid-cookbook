// The Fastly platform the handler runs on: backends, stores and cache override, for one request.
import { Backend } from "fastly:backend";
import { CacheOverride } from "fastly:cache-override";
import { ConfigStore } from "fastly:config-store";
import { env } from "fastly:env";
import { SecretStore } from "fastly:secret-store";

import profile from "#build-profile";
import { CONFIG_STORE, ORIGIN_SECRET_KEY, SECRET_STORE } from "./limits.js";
import { SELF_CHECK_TOKEN_KEY } from "./selfcheck.js";

const readSecret = async key => {
  const entry = await new SecretStore(SECRET_STORE).get(key);
  return entry ? entry.plaintext() : null;
};

export const fastlyEnv = event => ({
  platform: { fetch, Backend, CacheOverride },
  openConfig() {
    const store = new ConfigStore(CONFIG_STORE);
    return key => store.get(key);
  },
  readOriginSecret: () => readSecret(ORIGIN_SECRET_KEY),
  readSelfCheckToken: () => readSecret(SELF_CHECK_TOKEN_KEY),
  clientTls: event.client?.tlsProtocol ?? null,
  serviceVersion: env("FASTLY_SERVICE_VERSION"),
  profile
});
