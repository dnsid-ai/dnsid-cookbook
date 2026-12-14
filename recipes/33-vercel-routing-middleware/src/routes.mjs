// Demo Bank's routes, one canonical spelling each, shared by the middleware and Demo Bank.
//
// The path is compared byte for byte as received: nothing is decoded, lower-cased or collapsed. Any other spelling
// (a %, an upper-case letter, //, a trailing /, ; or any byte outside [a-z0-9/-]) matches no route and is refused
// before verification, so no spelling of the restricted route can get the ordinary policy. Dot segments and
// backslashes (`\`) are resolved by WHATWG URL parsing before the middleware sees the request, so they reach the
// target route they resolve to and get that route's own policy (see docs/security-model.md).

export const ROUTES = Object.freeze([
  { name: "accounts", pattern: /^\/api\/accounts$/ },
  { name: "account", pattern: /^\/api\/accounts\/acct-(?:[0-9a-f]{12}|treasury)$/ },
  { name: "internal", pattern: /^\/api\/internal$/ }
]);

// The internal route trusts only this governance ID: a reserved name nobody can register, so an active agent from
// the reader's own trust list is verified and then refused by policy there.
export const RESTRICTED_GOVERNANCE = "restricted.dnsid-edge.invalid";

/** The path of a request URL exactly as it was sent (no URL parsing, which would resolve dot segments). */
export function rawPath(url) {
  const afterScheme = url.replace(/^[a-z]+:\/\/[^/?#]*/i, "");
  const end = afterScheme.search(/[?#]/);
  return end === -1 ? afterScheme : afterScheme.slice(0, end);
}

/** The route name for a path, or null when the path isn't the exact spelling of a route. */
export function routeOf(path) {
  return ROUTES.find(({ pattern }) => pattern.test(path))?.name ?? null;
}
