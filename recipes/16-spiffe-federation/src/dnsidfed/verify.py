"""[DNSid] Verify Rackloria's signed federation binding.

One call answers three questions with the DNSid SDK:
  1. Who signed this? A DNSid identity whose record, keys and signature verify, governed by the pinned
     organization (governance ID + entity-key thumbprint) in Acme's policy.
  2. Is that identity still ACTIVE right now? Checked live: the registry's status service, and the
     C2SP transparency log, whose checkpoint must be witness-cosigned and fresh.
  3. Has the log stayed consistent? Every checkpoint must extend the last one this process trusted.

Two pieces of SDK state are handled differently on purpose:
  * A brand-new IdentityManager is built for every call, so no lifecycle answer is ever served from a
    cache: a revocation is seen on the next cycle.
  * One InMemoryCheckpointStore, owned by the controller, is shared by all of them, so a log that rolls
    back or forks between cycles is detected instead of being trusted again. (It lasts for the life of
    the process; persisting it across restarts is production hardening, see the README.)
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta

from dnsid import (
    IdentityManager, IdentityManagerDependencies, JoseProfile, TransportConfig, TrustedEntity,
    VerificationConfig, VerificationError,
)
from dnsid.c2sp_tlog import (
    C2spCheckpointConsistencyError, C2spTlogVerificationOptions, CheckpointStore,
    create_c2sp_tlog_verification_registry,
)

from .binding import Rejected
from .policy import Policy


@dataclass(frozen=True)
class Verified:
    payload: bytes           # the signed statement (checked next by binding.check_statement)
    signer: str              # the verified DNSid identity that signed it
    governance_id: str
    entity_key_thumbprint: str
    registry_state: str      # live status from the registry
    logged_state: str        # lifecycle state proven by the C2SP log
    checkpoint_size: int
    witness_time: datetime   # when the log checkpoint was cosigned


def new_identity_manager(policy: Policy, store: CheckpointStore) -> IdentityManager:
    """A fresh verifier for one cycle, sharing only the trusted-checkpoint store."""
    transport = TransportConfig(dns_server=policy.dns_server, ca_bundle_path=policy.ca_bundle_path,
                                private_address_hosts=list(policy.private_address_hosts))
    with open(policy.log_policy_file, "rb") as f:   # captured once from DNSID_LOG_POLICY_URL, never from the log
        log_policy = f.read()
    log_registry = create_c2sp_tlog_verification_registry(C2spTlogVerificationOptions(
        policy_document=log_policy,
        transport_config=transport,
        trusted_checkpoint_store=store,
        checkpoint_freshness_ms=int(policy.checkpoint_freshness_s * 1000),
        max_clock_skew_ms=int(policy.clock_skew_s * 1000),
    ))
    return IdentityManager.for_verification(
        IdentityManagerDependencies(log_registry=log_registry),
        verification=VerificationConfig(
            status_check_interval=timedelta(0),   # ask the status service on every call
            trusted_entities=[TrustedEntity(policy.governance_id, list(policy.entity_key_thumbprints))],
        ),
        transport=transport,
    )


def verify_binding(jws: str, policy: Policy, store: CheckpointStore, *,
                   new_manager=new_identity_manager, now=time.time) -> Verified:
    """Return what DNSid proved about the binding's signer, or raise Rejected."""
    try:
        with new_manager(policy, store) as manager:
            payload, vd = JoseProfile(resolver=manager).verify_jws(jws)        # 1. who signed it
            gi = (vd.record.gi or "").lower().rstrip(".")
            if gi != policy.governance_id:  # the SDK's TrustedEntity enforces this too; checked again here
                raise Rejected("GOVERNANCE_NOT_APPROVED", f"signer is governed by {gi!r}")
            ev = manager.verify_log_evidence(vd)                              # 2 + 3. lifecycle, log
            if ev.logged_state != "ACTIVE":
                raise Rejected("IDENTITY_NOT_ACTIVE", f"the log shows {ev.logged_state}")
            if ev.freshness_time.timestamp() > now() + policy.clock_skew_s:
                raise Rejected("EVIDENCE_STALE", "witness time is in the future")
            cp = ev.checkpoint  # "origin\nsize\nroot\n..."
            lines = (cp if isinstance(cp, (bytes, bytearray)) else str(cp).encode()).split(b"\n")
            return Verified(
                payload=payload, signer=vd.domain, governance_id=gi,
                entity_key_thumbprint=vd.signing_key_thumbprint,  # the ek key that verified the record's sg=
                registry_state=str(getattr(getattr(vd, "registry_status", None), "state", "")),
                logged_state=ev.logged_state,
                checkpoint_size=int(lines[1]) if len(lines) > 1 and lines[1].isdigit() else -1,
                witness_time=ev.freshness_time)
    except Rejected:
        raise
    except VerificationError as exc:
        raise Rejected(reason_for(exc), str(exc)) from exc
    except C2spCheckpointConsistencyError as exc:
        raise Rejected("LOG_INCONSISTENT", str(exc)) from exc
    except Exception as exc:  # anything unexpected is a failed verification, never a pass
        raise Rejected("VERIFICATION_ERROR", f"{type(exc).__name__}: {exc}") from exc


def reason_for(exc: VerificationError) -> str:
    """A readable reason for an SDK verification error. Every reason leads to the same action (withdraw);
    the name is only for the person reading the controller's log. Lifecycle is named only from the SDK's
    structured fields; anything else keeps the SDK's own code (e.g. a revoked signer's key set answering
    HTTP 410 surfaces as DNSID_TLS_ERROR, not as a guessed lifecycle state)."""
    code = getattr(exc.code, "name", str(exc.code))
    category = str(getattr(exc, "category", "") or "")
    state = str(getattr(exc, "agent_state", "") or "").upper()
    if category in ("LOG_ROLLBACK", "LOG_FORK", "LOG_INCONSISTENT"):
        return "LOG_INCONSISTENT"
    if code == "STATUS_NOT_ACTIVE" or category == "TERMINAL_STATE" or state in ("REVOKED", "RETIRED"):
        return "IDENTITY_NOT_ACTIVE"
    if code == "LOG_ERROR" and "too stale" in str(exc).lower():
        return "EVIDENCE_STALE"
    return {"COUNTERPARTY_NOT_ACCEPTED": "GOVERNANCE_NOT_APPROVED",   # wrong organization or entity key
            "SIGNATURE_INVALID": "BINDING_SIGNATURE_INVALID",
            "KEY_NOT_FOUND": "BINDING_SIGNATURE_INVALID",
            "RECORD_NOT_FOUND": "IDENTITY_NOT_FOUND"}.get(code, f"DNSID_{code}")
