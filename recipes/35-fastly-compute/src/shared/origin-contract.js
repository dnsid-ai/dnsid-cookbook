// What the verifier and Demo Bank agree on: the headers an allowed request reaches Demo Bank with, and the secrets and
// stores both read. Both programs import it. A change here is a new contract: ORIGIN_CONTRACT_VERSION must change with
// it (tests/unit/demo-bank.test.mjs fails otherwise), and an update across two versions stops before it activates
// anything (scripts/lib/lifecycle.mjs), since a verifier and a Demo Bank of different contracts can't serve together.
export const ORIGIN_CONTRACT_VERSION = 1;
export const ORIGIN_SECRET_HEADER = "x-origin-auth";
export const VERIFIED_DOMAIN_HEADER = "x-dnsid-verified-domain";
export const GOVERNANCE_HEADER = "x-dnsid-governance";
export const SECRET_STORE = "dnsid_edge_secrets";
export const ORIGIN_SECRET_KEY = "origin_secret";
export const EVIDENCE_TOKEN_KEY = "evidence_token";
