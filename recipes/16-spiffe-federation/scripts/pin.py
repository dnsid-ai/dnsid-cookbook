"""Capture Acme's two trust inputs from the local registry (trust on first use, at bootstrap only).

    python scripts/pin.py SIGNER_FQDN GOVERNANCE_ID OUT_DIR

1. The entity-key pin: RFC 7638 thumbprints of the keys at the signer's published ek= URL. The URL is
   accepted only if the record's gi= is exactly GOVERNANCE_ID and the URL is HTTPS on that domain or a
   subdomain. This locates Rackloria's organizational key; the pin is what makes it trusted from then on.
2. The C2SP log trust policy, from DNSID_LOG_POLICY_URL only: never derived from the log reference or
   anything the log or the identity record says.

Needs only public inputs: DNSID_DNS_SERVER, DNSID_CA_BUNDLE, DNSID_LOG_POLICY_URL. In production, obtain
both values from Rackloria and from your log operator out of band.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path


class RecordError(ValueError):
    pass


def parse_record(dig_output: str) -> dict[str, str]:
    """`dig +short` of a _dnsid TXT record: quoted 255-byte strings forming one `k=v;k=v` value."""
    joined = "".join(part.strip('"') for part in dig_output.split('" "')).strip().strip('"')
    out: dict[str, str] = {}
    for item in joined.split(";"):
        k, sep, v = item.strip().partition("=")
        if sep:
            if k in out:
                raise RecordError(f"duplicate {k}= in the _dnsid record")
            out[k] = v
    return out


def entity_key_url(record: dict[str, str], governance: str) -> str:
    """Where the governance organization publishes its entity key, or RecordError."""
    gi = record.get("gi", "")
    if not gi:
        raise RecordError("the _dnsid record has no gi= (not published yet?)")
    if gi.rstrip(".") != governance:
        raise RecordError(f"gi={gi!r} is not the expected governance ID {governance}")
    ek = record.get("ek", "")
    u = urllib.parse.urlsplit(ek)
    host = u.hostname or ""
    if u.scheme != "https" or u.netloc != host or u.query or u.fragment or not u.path.startswith("/"):
        raise RecordError(f"ek= must be a plain https URL, got {ek!r}")
    if not (host == governance or host.endswith("." + governance)):
        raise RecordError(f"ek= host {host!r} is not {governance} or one of its subdomains")
    return ek


def thumbprints(entity_key_document: bytes) -> list[str]:
    from dnsid.models import JWK  # RFC 7638 thumbprint, as the SDK computes it
    keys = json.loads(entity_key_document).get("keys") or []
    if not keys:
        raise RecordError("the entity-key document lists no keys")
    return sorted(JWK.from_dict(k).thumbprint() for k in keys)


def https_get(url: str) -> bytes:
    """Fetch a local-registry URL from the host: *.test names go to the local TLS proxy on 127.0.0.1.
    Retries briefly: right after `dnsid local up` the proxy may not be serving TLS for a new name yet."""
    u = urllib.parse.urlsplit(url)
    return subprocess.run(["curl", "-sSf", "--max-time", "10", "--max-filesize", "1048576",
                           "--retry", "10", "--retry-all-errors", "--retry-delay", "1",
                           "--resolve", f"{u.hostname}:{u.port or 443}:127.0.0.1",
                           "--cacert", os.environ["DNSID_CA_BUNDLE"], url], check=True, capture_output=True).stdout


COMPLETE = ("v", "ek", "gi", "ku", "su", "sg")  # a fully published record (gi= appears ~1 s after issue)


def published_record(signer: str, wait_s: int = 30) -> dict[str, str]:
    """The signer's _dnsid record from the recipe's DNS server; waits until it is fully published."""
    host, port = os.environ["DNSID_DNS_SERVER"].rsplit(":", 1)
    for _ in range(wait_s):
        out = subprocess.run(["dig", f"@{host}", "-p", port, f"_dnsid.{signer}", "TXT", "+short"],
                             capture_output=True, text=True).stdout
        if out.strip():
            record = parse_record(out)
            if all(record.get(k) for k in COMPLETE):
                return record
        time.sleep(1)
    raise RecordError(f"_dnsid.{signer} was not fully published ({', '.join(COMPLETE)}) within {wait_s}s")


def main(signer: str, governance: str, out_dir: str) -> None:
    pins = thumbprints(https_get(entity_key_url(published_record(signer), governance)))
    log_policy = https_get(os.environ["DNSID_LOG_POLICY_URL"])
    if not log_policy.startswith(b"log "):
        raise RecordError("unexpected log policy document")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "pins.json").write_text(json.dumps(pins) + "\n")
    (out / "log-policy.txt").write_bytes(log_policy)
    print(f"pinned {governance} entity key {pins}; log policy captured from DNSID_LOG_POLICY_URL")


if __name__ == "__main__":
    main(*sys.argv[1:4])
