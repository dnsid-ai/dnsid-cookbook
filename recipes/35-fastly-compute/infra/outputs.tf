output "suffix" {
  description = "The random suffix every resource name carries."
  value       = local.suffix
}

output "endpoint" {
  description = "The verifier's address."
  value       = "https://${local.edge_host}"
}

output "edge_host" {
  value = local.edge_host
}

output "origin_endpoint" {
  description = "Demo Bank's own address (it answers only requests carrying the origin secret)."
  value       = "https://${local.origin_host}"
}

output "origin_host" {
  value = local.origin_host
}

output "verifier_service_id" {
  value = fastly_service_compute.verifier.id
}

output "demo_bank_service_id" {
  value = fastly_service_compute.demo_bank.id
}

output "verifier_package_hash" {
  description = "The files hash of the verifier's package, as Fastly reports it for the active version (the demo's preflight compares them)."
  value       = data.fastly_package_hash.verifier.hash
}

output "secret_store_id" {
  value = fastly_secretstore.secrets.id
}

output "config_store_id" {
  description = "The Config Store of the slot this apply wrote (var.policy_slot)."
  value       = var.policy_slot == "a" ? fastly_configstore.policy.id : fastly_configstore.policy_b.id
}

output "policy_slot" {
  value = var.policy_slot
}

output "policy_store_ids" {
  value = { a = fastly_configstore.policy.id, b = fastly_configstore.policy_b.id }
}

output "policy_slots" {
  description = "Each slot's entries as applied."
  value       = { a = fastly_configstore_entries.policy.entries, b = fastly_configstore_entries.policy_b.entries }
}

output "versions" {
  description = "The version each service's apply left as its newest (a draft until scripts/deploy.sh activates it)."
  value       = { verifier = fastly_service_compute.verifier.cloned_version, demo_bank = fastly_service_compute.demo_bank.cloned_version }
}

output "resource_names" {
  description = "What teardown.sh checks is gone from the account afterwards."
  value = {
    services      = [fastly_service_compute.verifier.name, fastly_service_compute.demo_bank.name]
    config_stores = [fastly_configstore.policy.name, fastly_configstore.policy_b.name]
    secret_stores = [fastly_secretstore.secrets.name]
    kv_stores     = [fastly_kvstore.evidence.name]
    domains       = [local.edge_host, local.origin_host]
  }
}

output "policy" {
  description = "The entries this apply wrote, to the slot var.policy_slot names."
  value       = var.policy_slot == "a" ? fastly_configstore_entries.policy.entries : fastly_configstore_entries.policy_b.entries
}
