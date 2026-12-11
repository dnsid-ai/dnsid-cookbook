# Two Compute services on their own edgecompute.app names: the DNSid verifier, and Demo Bank (the sample origin, which
# answers only requests carrying the origin secret). A Config Store holds the verifier's route policy; a Secret Store,
# linked to both, holds the origin secret and the live tests' evidence token, which scripts/deploy.sh writes with the
# Fastly CLI so they never land in Terraform state; a KV Store, linked to Demo Bank only, holds Demo Bank's per-test
# ingress and protected-access records (one-hour TTL). Every name carries a random suffix. Fastly is global: no region.
# The edgecompute.app names are each service's `domain` block, as the Fastly CLI attaches them: Fastly's versionless
# domains (fastly_domain) refuse any name ending in edgecompute.app.
#
# An apply only makes drafts (`activate = false`, `stage = false`): scripts/deploy.sh activates them through the API,
# staged and checked first on an update (scripts/lib/lifecycle.mjs). The policy has two slots, two Config Stores: the
# verifier's version links one (var.policy_slot). An update writes the policy to the slot the active version doesn't
# link and keeps the other exactly as Fastly serves it (var.kept_policy), since a Config Store's contents are live for
# every version; the previous version and its slot stay as they were, to roll back to.

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  suffix      = random_id.suffix.hex
  edge_host   = "dnsid-edge-${local.suffix}.edgecompute.app"
  origin_host = "dnsid-demo-bank-${local.suffix}.edgecompute.app"
  # The verifier's backend timeouts (ms); the same values as BACKEND_TIMEOUTS in src/verifier/limits.js.
  timeouts = { connect = 1000, first_byte = 2000, between_bytes = 1000 }
  # The policy this apply writes, to the slot var.policy_slot names.
  policy = {
    "host"             = local.edge_host
    "origin_host"      = local.origin_host
    "routes"           = "accounts,internal"
    "trusted.accounts" = local.trusted_accounts
    "trusted.internal" = local.trusted_internal
  }
  slot_entries = {
    a = var.policy_slot == "a" || var.kept_policy == null ? local.policy : var.kept_policy
    b = var.policy_slot == "b" || var.kept_policy == null ? local.policy : var.kept_policy
  }
}

data "fastly_package_hash" "verifier" {
  filename = "${path.module}/${var.verifier_package}"
}

data "fastly_package_hash" "demo_bank" {
  filename = "${path.module}/${var.demo_bank_package}"
}

# Deleting a Secret Store deletes the secrets in it, including the two deploy.sh wrote.
resource "fastly_secretstore" "secrets" {
  name = "dnsid-edge-secrets-${local.suffix}"
}

# Demo Bank's test records. Deleting it needs its service link gone first, which teardown.sh's retried destroy handles.
resource "fastly_kvstore" "evidence" {
  name          = "dnsid-edge-evidence-${local.suffix}"
  force_destroy = true
}

resource "fastly_configstore" "policy" {
  name          = "dnsid-edge-policy-${local.suffix}"
  force_destroy = true
}

resource "fastly_configstore_entries" "policy" {
  store_id       = fastly_configstore.policy.id
  manage_entries = true
  entries        = local.slot_entries.a
}

# The second policy slot (B).
resource "fastly_configstore" "policy_b" {
  name          = "dnsid-edge-policy-b-${local.suffix}"
  force_destroy = true
}

resource "fastly_configstore_entries" "policy_b" {
  store_id       = fastly_configstore.policy_b.id
  manage_entries = true
  entries        = local.slot_entries.b
}

resource "fastly_service_compute" "demo_bank" {
  name          = "dnsid-demo-bank-${local.suffix}"
  comment       = "Demo Bank: the sample origin behind the DNSid verifier (synthetic data). Made by the dnsid-fastly-compute quick start."
  force_destroy = true
  activate      = false
  stage         = false

  domain {
    name = local.origin_host
  }

  package {
    filename         = "${path.module}/${var.demo_bank_package}"
    source_code_hash = data.fastly_package_hash.demo_bank.hash
  }

  resource_link {
    name        = "dnsid_edge_secrets"
    resource_id = fastly_secretstore.secrets.id
  }

  resource_link {
    name        = "dnsid_edge_evidence"
    resource_id = fastly_kvstore.evidence.id
  }
}

resource "fastly_service_compute" "verifier" {
  name          = "dnsid-edge-${local.suffix}"
  comment       = "DNSid verifier for RFC 9421 signed agent requests. Made by the dnsid-fastly-compute quick start."
  force_destroy = true
  activate      = false
  stage         = false

  domain {
    name = local.edge_host
  }

  package {
    filename         = "${path.module}/${var.verifier_package}"
    source_code_hash = data.fastly_package_hash.verifier.hash
  }

  # DNS over HTTPS: the identity's TXT record and every evidence host's addresses. Evidence hosts themselves are
  # reached only through dynamic backends the program creates for addresses it has validated.
  backend {
    name                  = "doh"
    address               = "cloudflare-dns.com"
    port                  = 443
    use_ssl               = true
    ssl_cert_hostname     = "cloudflare-dns.com"
    ssl_sni_hostname      = "cloudflare-dns.com"
    override_host         = "cloudflare-dns.com"
    min_tls_version       = "1.2"
    connect_timeout       = local.timeouts.connect
    first_byte_timeout    = local.timeouts.first_byte
    between_bytes_timeout = local.timeouts.between_bytes
  }

  # The origin: Demo Bank. Another API here is design work first: it must refuse calls around the verifier, and it would
  # receive the origin secret on every allowed request without a way to check it unless it is a Compute service linked
  # to this Secret Store.
  backend {
    name                  = "origin"
    address               = local.origin_host
    port                  = 443
    use_ssl               = true
    ssl_cert_hostname     = local.origin_host
    ssl_sni_hostname      = local.origin_host
    override_host         = local.origin_host
    min_tls_version       = "1.2"
    connect_timeout       = local.timeouts.connect
    first_byte_timeout    = 15000
    between_bytes_timeout = 10000
  }

  resource_link {
    name        = "dnsid_edge_config"
    resource_id = var.policy_slot == "a" ? fastly_configstore.policy.id : fastly_configstore.policy_b.id
  }

  resource_link {
    name        = "dnsid_edge_secrets"
    resource_id = fastly_secretstore.secrets.id
  }

  depends_on = [fastly_configstore_entries.policy, fastly_configstore_entries.policy_b]
}
