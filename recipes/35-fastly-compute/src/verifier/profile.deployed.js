// The build profile of the package that is deployed. HTTPS only, evidence over HTTPS on port 443 to public addresses
// only, no private hosts and no extra CA. The local build (scripts/build.mjs --profile local) replaces this module for
// tests under Viceroy; a unit test fails if this one ever stops being the strict one.
export default Object.freeze({
  name: "deployed",
  allowInsecureDownstream: false,
  privateAddressHosts: Object.freeze([]),
  evidencePort: 443,
  evidenceCaCertificate: undefined
});
