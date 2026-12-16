"""
Live ingest: CT stream -> detect() -> SQLite.

Run: PYTHONPATH=src python -m detector.ingest --minutes 60
"""

# dataclass: generates __init__, __repr__ and == for a simple record class
from dataclasses import dataclass
# datetime/timezone: convert the stream's Unix timestamps into readable UTC times
from datetime import datetime, timezone
import time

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

class RecentSet:
    
    """Remembers hostnames seen recently, so repeats can be skipped.

    Why repeats happen: one certificate is usually submitted to 2-3 CT logs, and both
    the precertificate and the final certificate get logged, so the same hostname
    arrives several times within minutes.

    How: two generations of sets. Every `window` seconds, `current` becomes `previous`
    and a fresh `current` starts; the old `previous` is thrown away.
    Anything seen in the last `window` seconds is always remembered (up to 2 * window),
    with no cliff at reset time, and memory stays bounded.
    """

    def __init__(self, window: float = 300, clock=time.monotonic):
        self.window = window          # seconds per generation (300 = 5 min)
        # clock is a parameter so tests can pass a fake one instead of waiting 5 minutes.
        # time.monotonic (not time.time): it never jumps backwards when the Mac adjusts its clock
        self.clock = clock
        self.current: set[str] = set()
        self.previous: set[str] = set()
        self.rotated_at = clock()     # when the current generation started

    def _maybe_rotate(self) -> None:
        """Start a new generation if the current one is older than `window`."""
        elapsed = self.clock() - self.rotated_at
        if elapsed >= 2 * self.window:
            # gap longer than both generations (e.g. stream was down): both are stale
            self.previous, self.current = set(), set()
            self.rotated_at = self.clock()
        elif elapsed >= self.window:
            self.previous, self.current = self.current, set()
            self.rotated_at = self.clock()

    def seen(self, host: str) -> bool:
        """True if host is a recent repeat. Otherwise remember it and return False."""
        self._maybe_rotate()
        if host in self.current:
            return True
        if host in self.previous:
            # refresh: copy into current so a host that keeps reappearing stays remembered
            self.current.add(host)
            return True
        self.current.add(host)
        return False

    def __len__(self) -> int:
        # how many hostnames are held in memory (a quick way to watch memory use)
        return len(self.current) + len(self.previous)