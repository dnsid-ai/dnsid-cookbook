# Each route's trusted governance, as the Config Store gets it: the input with spaces and empty items removed.
# Case is left alone: governance IDs are DNS names, which the verifier normalizes, but an entity-key pin is an RFC 7638
# base64url thumbprint, which is case-sensitive and must reach the verifier byte for byte.
locals {
  trusted_accounts = join(",", compact(split(",", replace(var.trusted_governance, " ", ""))))
  trusted_internal = join(",", compact(split(",", replace(var.restricted_governance, " ", ""))))
}
