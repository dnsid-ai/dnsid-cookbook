# What Terraform would create, planned from this configuration with a mock Fastly provider (no account, no login):
# `terraform init -backend=false && terraform test` in infra/ (tests/unit/infra-policy.test.mjs runs it).
mock_provider "fastly" {}

# apply, against the mock: the random suffix is known only then. Nothing leaves this machine.
run "quick_start" {
  command = apply

  variables {
    trusted_governance = " DNSid-Sandbox.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxA , other.example "
  }

  assert {
    condition     = [for d in fastly_service_compute.verifier.domain : d.name] == [local.edge_host] && [for d in fastly_service_compute.demo_bank.domain : d.name] == [local.origin_host]
    error_message = "each service is on its own edgecompute.app name, as its domain block"
  }
  assert {
    condition     = endswith(local.edge_host, ".edgecompute.app") && endswith(local.origin_host, ".edgecompute.app") && local.edge_host != local.origin_host
    error_message = "two distinct edgecompute.app names"
  }
  assert {
    condition = fastly_configstore_entries.policy.entries == tomap({
      "host"             = local.edge_host
      "origin_host"      = local.origin_host
      "routes"           = "accounts,internal"
      "trusted.accounts" = "DNSid-Sandbox.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxA,other.example"
      "trusted.internal" = "restricted.dnsid-edge.invalid"
    })
    error_message = "the policy: spaces go, names and pins keep their case"
  }
  assert {
    condition     = alltrue([for b in fastly_service_compute.verifier.backend : b.address == local.origin_host && b.ssl_cert_hostname == local.origin_host && b.ssl_sni_hostname == local.origin_host && b.override_host == local.origin_host && b.use_ssl if b.name == "origin"]) && length([for b in fastly_service_compute.verifier.backend : b if b.name == "origin"]) == 1
    error_message = "the origin backend is the policy's origin_host, over TLS, on all four host fields"
  }
  assert {
    condition     = toset([for l in fastly_service_compute.verifier.resource_link : l.name]) == toset(["dnsid_edge_config", "dnsid_edge_secrets"]) && toset([for l in fastly_service_compute.demo_bank.resource_link : l.name]) == toset(["dnsid_edge_secrets", "dnsid_edge_evidence"])
    error_message = "the verifier reads the policy and the secrets; Demo Bank the secrets and its records"
  }
  assert {
    condition     = !fastly_service_compute.verifier.activate && !fastly_service_compute.verifier.stage && !fastly_service_compute.demo_bank.activate && !fastly_service_compute.demo_bank.stage
    error_message = "an apply only makes drafts: scripts/deploy.sh activates them"
  }
  assert {
    condition     = one([for l in fastly_service_compute.verifier.resource_link : l.resource_id if l.name == "dnsid_edge_config"]) == fastly_configstore.policy.id && fastly_configstore_entries.policy_b.entries == fastly_configstore_entries.policy.entries
    error_message = "from nothing: the verifier links slot A, and both slots hold the policy"
  }
}

# An update to slot B: the new trust list is written there and linked; slot A keeps exactly the entries it was given.
run "update_to_slot_b" {
  command = apply

  variables {
    trusted_governance = "dnsid-sandbox.io,second.example"
    policy_slot        = "b"
    kept_policy        = { "host" = "kept.example", "origin_host" = "bank.example", "routes" = "accounts,internal", "trusted.accounts" = "dnsid-sandbox.io", "trusted.internal" = "restricted.dnsid-edge.invalid" }
  }

  assert {
    condition     = one([for l in fastly_service_compute.verifier.resource_link : l.resource_id if l.name == "dnsid_edge_config"]) == fastly_configstore.policy_b.id && fastly_configstore_entries.policy_b.entries["trusted.accounts"] == "dnsid-sandbox.io,second.example"
    error_message = "the candidate slot B is linked and holds the new policy"
  }
  assert {
    condition     = fastly_configstore_entries.policy.entries == tomap({ "host" = "kept.example", "origin_host" = "bank.example", "routes" = "accounts,internal", "trusted.accounts" = "dnsid-sandbox.io", "trusted.internal" = "restricted.dnsid-edge.invalid" })
    error_message = "the active slot A keeps exactly what it was given"
  }
}

run "unknown_slot" {
  command = plan

  variables {
    policy_slot = "c"
  }

  expect_failures = [var.policy_slot]
}

# Trust lists the verifier would refuse are refused before anything is planned: a malformed list, a short or
# non-canonical pin, a governance ID listed twice, and an empty list (either route's).
run "malformed_trust" {
  command = plan

  variables {
    trusted_governance = "dnsid-sandbox.io;rm -rf"
  }

  expect_failures = [var.trusted_governance]
}

run "short_pin" {
  command = plan

  variables {
    trusted_governance = "dnsid-sandbox.io#AbC_dEf-123"
  }

  expect_failures = [var.trusted_governance]
}

run "non_canonical_pin" {
  command = plan

  variables {
    trusted_governance = "dnsid-sandbox.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxB"
  }

  expect_failures = [var.trusted_governance]
}

run "duplicate_governance" {
  command = plan

  variables {
    trusted_governance = "dnsid-sandbox.io, DNSid-Sandbox.io#AbC_dEf-0123456789abcdefghijklmnopqrstuvwxA"
  }

  expect_failures = [var.trusted_governance]
}

run "empty_trust" {
  command = plan

  variables {
    trusted_governance = " , "
  }

  expect_failures = [var.trusted_governance]
}

# /internal's list, by the same rules: the verifier loads it before any request, so an empty one breaks every route.
run "empty_restricted" {
  command = plan

  variables {
    restricted_governance = ""
  }

  expect_failures = [var.restricted_governance]
}
