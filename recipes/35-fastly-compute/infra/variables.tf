variable "trusted_governance" {
  description = "Governance IDs the protected route (/accounts) trusts, comma-separated (the quick start's DNSID_TRUSTED_GOVERNANCE)."
  type        = string
  default     = "dnsid-sandbox.io"

  # The verifier's policy loader (src/verifier/config.js) is the one source of these rules: scripts/deploy.sh runs it on
  # the input before anything is made. These validations refuse the same malformed lists for a direct `terraform apply`
  # (non-ASCII names only in their xn-- form): DNS names, each pin a canonical 43-character RFC 7638 thumbprint, no ID
  # twice, not empty. tests/unit/infra-policy.test.mjs compares them with the loader.
  validation {
    condition     = alltrue([for e in compact(split(",", replace(var.trusted_governance, " ", ""))) : can(regex("^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\\.)*[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\\.?(#[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048](\\|[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])*)?$", e)) && !can(regex("^[0-9.]+$", split("#", e)[0]))])
    error_message = "trusted_governance is a comma-separated list of governance IDs (DNS names), each optionally pinned as <id>#<thumbprint>|<thumbprint> (43-character RFC 7638 thumbprints)."
  }
  validation {
    condition     = length(compact(split(",", replace(var.trusted_governance, " ", "")))) > 0
    error_message = "trusted_governance is empty: a route trusts at least one governance ID."
  }
  validation {
    condition     = length(distinct([for e in compact(split(",", replace(var.trusted_governance, " ", ""))) : trimsuffix(lower(split("#", e)[0]), ".")])) == length(compact(split(",", replace(var.trusted_governance, " ", ""))))
    error_message = "trusted_governance lists a governance ID twice."
  }
}

variable "restricted_governance" {
  description = "The governance the restricted route (/internal) trusts: a placeholder no sandbox agent has, so an active agent allowed on /accounts is refused there by policy."
  type        = string
  default     = "restricted.dnsid-edge.invalid"

  # The same rules as trusted_governance's: the verifier loads both routes' lists before any request.
  validation {
    condition     = alltrue([for e in compact(split(",", replace(var.restricted_governance, " ", ""))) : can(regex("^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\\.)*[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\\.?(#[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048](\\|[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])*)?$", e)) && !can(regex("^[0-9.]+$", split("#", e)[0]))])
    error_message = "restricted_governance is a comma-separated list of governance IDs (DNS names), each optionally pinned as <id>#<thumbprint>|<thumbprint> (43-character RFC 7638 thumbprints)."
  }
  validation {
    condition     = length(compact(split(",", replace(var.restricted_governance, " ", "")))) > 0
    error_message = "restricted_governance is empty: a route trusts at least one governance ID."
  }
  validation {
    condition     = length(distinct([for e in compact(split(",", replace(var.restricted_governance, " ", ""))) : trimsuffix(lower(split("#", e)[0]), ".")])) == length(compact(split(",", replace(var.restricted_governance, " ", ""))))
    error_message = "restricted_governance lists a governance ID twice."
  }
}

variable "policy_slot" {
  description = "The policy slot (a or b) the verifier's new version links and this apply writes; scripts/deploy.sh picks the one the active version doesn't link."
  type        = string
  default     = "a"

  validation {
    condition     = contains(["a", "b"], var.policy_slot)
    error_message = "policy_slot is a or b."
  }
}

variable "kept_policy" {
  description = "The other slot's entries exactly as Fastly serves them (scripts/lib/lifecycle.mjs reads them); null from nothing, when both slots get the policy."
  type        = map(string)
  default     = null
}

variable "verifier_package" {
  description = "The verifier's Compute package (scripts/build.mjs writes it)."
  type        = string
  default     = "../pkg/dnsid-edge.tar.gz"
}

variable "demo_bank_package" {
  description = "Demo Bank's Compute package (scripts/build.mjs writes it)."
  type        = string
  default     = "../pkg/demo-bank.tar.gz"
}
