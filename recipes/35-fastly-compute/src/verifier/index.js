// The Fastly Compute entry point: the platform (platform.js) wired to the handler.
import "../shims/abort.js";
import { enforceExplicitBackends } from "fastly:backend";

import { handleRequest } from "./handler.js";
import { fastlyEnv } from "./platform.js";

// No fetch may create a backend implicitly: evidence goes through the transport's validated dynamic backends, DoH and
// the origin through their static backends.
enforceExplicitBackends();

addEventListener("fetch", event => event.respondWith(handleRequest(event.request, fastlyEnv(event))));
