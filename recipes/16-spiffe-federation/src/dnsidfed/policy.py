"""Acme's federation policy: which organization may speak for which SPIFFE trust domain, and how fresh
its evidence must be. Loaded from the TOML file that `make bootstrap` renders."""
from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass
from pathlib import Path


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Policy:
    # [federation]
    trust_domain: str                        # SPIFFE trust domain this policy governs
    governance_id: str                       # the only DNSid organization allowed to speak for it
    entity_key_thumbprints: tuple[str, ...]  # pinned RFC 7638 thumbprints of that organization's entity key
    signer_pattern: str                      # DNSid identities allowed to sign the binding
    binding_url: str
    bundle_endpoint_url: str
    bundle_endpoint_spiffe_id: str
    federated_entries: tuple[str, ...]       # Acme SPIFFE IDs that may talk to the trust domain
    # [verification]
    log_policy_file: str                     # C2SP log trust policy, captured once from DNSID_LOG_POLICY_URL
    dns_server: str
    ca_bundle_path: str
    private_address_hosts: tuple[str, ...] = (".test",)
    poll_interval_s: float = 5.0
    checkpoint_freshness_s: float = 300.0    # max age of the witness-cosigned log checkpoint
    max_statement_age_s: float = 900.0
    clock_skew_s: float = 60.0

    def signer_allowed(self, fqdn: str) -> bool:
        return fnmatch.fnmatchcase(fqdn.lower().rstrip("."), self.signer_pattern.lower())


def load_policy(path: str | Path) -> Policy:
    data = tomllib.loads(Path(path).read_text())
    fields = {**data.get("federation", {}), **data.get("verification", {})}
    try:
        p = Policy(**{k: tuple(v) if isinstance(v, list) else v for k, v in fields.items()})
    except TypeError as exc:  # missing or unknown key
        raise PolicyError(f"invalid policy {path}: {exc}") from exc
    if not p.entity_key_thumbprints:
        raise PolicyError("entity_key_thumbprints must pin at least one entity key")
    if not p.signer_pattern.endswith("." + p.governance_id):
        raise PolicyError("signer_pattern must be beneath governance_id")
    return p
