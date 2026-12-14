// Finds and redacts deployment- and account-specific material in report text:
// the Vercel login redirect (its nonce and the address it carries), real project
// and deployment addresses, Vercel ids and private JWK members.
//
// redact() is idempotent: placeholders such as <nonce>, <url>, <project>.vercel.app,
// <team-id> and the test address dnsid-vercel-0123456789abcdef.vercel.app are left as they are.

// The fixed project address the unit tests use; not a real deployment.
const TEST_PROJECT_HEX = "0123456789abcdef";

const RULES = [
  {
    // The address Vercel's login redirect carries back (a real https URL; the
    // tests' loopback and one-letter values are not deployment material).
    name: "Vercel login redirect address (sso-api?url=)",
    pattern: /sso-api\?url=(?!<)(?:https?(?::\/\/|%3A%2F%2F))(?!127\.0\.0\.1|localhost)[^&\s"'`)|]+/gi,
    replace: () => "sso-api?url=<url>"
  },
  {
    name: "Vercel login redirect nonce",
    pattern: /nonce=[0-9a-f]{16,}/gi,
    replace: () => "nonce=<nonce>"
  },
  {
    // dnsid-vercel-<16 hex>.vercel.app, or a deployment's
    // dnsid-vercel-<16 hex>-<deployment hash>-<team>.vercel.app (also inside an encoded URL).
    name: "Vercel project or deployment address",
    pattern: /dnsid-vercel-([0-9a-f]{16})((?:-[A-Za-z0-9<>]+)*)\.vercel\.app/g,
    skip: match => match[1] === TEST_PROJECT_HEX,
    replace: match => (match[2] ? "<project>-<deployment>-<team>.vercel.app" : "<project>.vercel.app")
  },
  {
    name: "Vercel id (team_, prj_, dpl_)",
    pattern: /\b(team|prj|dpl)_[A-Za-z0-9]{10,}\b/g,
    replace: match => ({ team: "<team-id>", prj: "<project-id>", dpl: "<deployment-id>" })[match[1]]
  },
  {
    name: "private JWK member \"d\"",
    pattern: /"d"\s*:\s*"[A-Za-z0-9_-]{20,}"/g,
    replace: () => "\"d\":\"<redacted>\""
  }
];

/** Every unredacted value in text, as [{ name, match }]. */
export function findUnredacted(text) {
  const found = [];
  for (const rule of RULES) {
    for (const match of String(text).matchAll(rule.pattern)) {
      if (!rule.skip?.(match)) found.push({ name: rule.name, match: match[0] });
    }
  }
  return found;
}

/** text with each unredacted value replaced by its placeholder. */
export function redact(text) {
  let out = String(text);
  for (const rule of RULES) {
    out = out.replace(rule.pattern, (...args) => {
      const groups = args.slice(0, -2); // [match, ...captures]; drop offset and input
      return rule.skip?.(groups) ? groups[0] : rule.replace(groups);
    });
  }
  return out;
}
