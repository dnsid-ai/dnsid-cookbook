// The build profile of the package that is deployed. HTTPS only, evidence over HTTPS on port 443 to public addresses
// only, no private hosts and no extra CA. A unit test fails if this module ever stops being the strict deployed profile.
export default Object.freeze({
  name: "deployed",
  allowInsecureDownstream: false,
  privateAddressHosts: Object.freeze([]),
  evidencePort: 443,
  evidenceCaCertificate: undefined
});
