"""DNSid-verified SPIFFE federation (DNSid cookbook recipe 16).

Three layers, kept separate:
  [DNSid]  organizational trust: should Acme's SPIRE hold Rackloria's bundle at all? (this package)
  [SPIFFE] workload authentication: SPIRE issues SVIDs; mTLS checks them against trusted bundles
  [AuthZ]  workload authorization: each API admits only the SPIFFE IDs on its own allow-list

Read in this order: policy.py (Acme's decision record), verify.py (the DNSid check), binding.py (the
signed statement and CA coverage), controller.py (verify, then install or withdraw), publisher.py
(Rackloria's side).
"""

BINDING_TYPE = "dnsid-spiffe-federation+v0"
