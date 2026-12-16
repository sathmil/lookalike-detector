"""
Live ingest: CT stream -> detect() -> SQLite.

Run: PYTHONPATH=src python -m detector.ingest --minutes 60
"""

# dataclass: generates __init__, __repr__ and == for a simple record class
from dataclasses import dataclass
# datetime/timezone: convert the stream's Unix timestamps into readable UTC times
from datetime import datetime, timezone


@dataclass
class Sighting:
    """One hostname from one certificate, with the certificate's details."""
    hostname: str               # lowercased, "*." removed: the dedupe key and what we store
    wildcard: bool              # the certificate covered "*.hostname"
    seen_at: str                # when the stream saw the certificate (UTC ISO)
    cert_issued_at: str | None  # certificate not_before (UTC ISO)
    issuer: str | None          # issuing CA organization
    ct_log: str | None          # which CT log it came from


def _iso(epoch: float | None) -> str | None:
    # Unix seconds -> "2026-12-16T13:41:08+00:00"; None stays None
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")


def parse_message(msg: dict) -> list[Sighting]:
    """Turn one stream message into Sightings. Non-certificate messages give []."""
    if msg.get("message_type") != "certificate_update":
        return []
    data = msg.get("data") or {}
    cert = data.get("leaf_cert") or {}

    seen_at = _iso(data.get("seen")) or datetime.now(timezone.utc).isoformat(timespec="seconds")
    issued = _iso(cert.get("not_before"))
    issuer = (cert.get("issuer") or {}).get("O")
    ct_log = (data.get("source") or {}).get("name")

    # one certificate often lists both "x.com" and "*.x.com": keep one Sighting per hostname
    by_host: dict[str, Sighting] = {}
    for raw in cert.get("all_domains") or []:
        host = raw.strip().lower()
        wildcard = host.startswith("*.")
        host = host.removeprefix("*.")
        if host in by_host:
            by_host[host].wildcard = by_host[host].wildcard or wildcard
        else:
            by_host[host] = Sighting(host, wildcard, seen_at, issued, issuer, ct_log)
    return list(by_host.values())