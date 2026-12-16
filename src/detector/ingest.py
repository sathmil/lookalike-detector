"""
Live ingest: CT stream -> detect() -> SQLite.

Run: PYTHONPATH=src python -m detector.ingest --minutes 60
"""

# dataclass: generates __init__, __repr__ and == for a simple record class
from dataclasses import dataclass
# datetime/timezone: convert the stream's Unix timestamps into readable UTC times
from datetime import datetime, timezone
import time
import sqlite3
from .types import Result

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

class Writer:
    """Buffers hits in memory and writes them to SQLite in one commit every `every` seconds.

    Only hostnames with at least one flag or review are kept (decision 2b): ~99% of
    hostnames match nothing and are only counted, never stored.
    Batching: one commit per 5 s instead of one per hit; a crash loses at most 5 s.
    """

    def __init__(self, conn: sqlite3.Connection, run_id: int, every: float = 5.0, clock=time.monotonic):
        self.conn = conn
        self.run_id = run_id            # every stored domain is tagged with the run that saw it
        self.every = every              # seconds between commits
        self.clock = clock              # injectable, like RecentSet, so tests don't wait
        self.last_flush = clock()
        # pending rows, one list per table; each row is a tuple in column order
        self.domains: list[tuple] = []
        self.results: list[tuple] = []
        self.matches: list[tuple] = []

    def add(self, s: Sighting, results: dict[str, Result]) -> str | None:
        """Queue one hostname's rows if it was flagged or reviewed.

        Returns "flag" or "review" (the host's worst outcome) so the stats can count it,
        or None if there was nothing to store.
        """
        # keep only brands that need attention; allowlisted and weak matches are "ignore"
        hits = [r for r in results.values() if r.outcome in ("flag", "review")]
        if not hits:
            return None

        # one domains row per hostname: the certificate details from parse_message
        self.domains.append((s.hostname, s.seen_at, s.cert_issued_at, s.issuer,
                             s.ct_log, int(s.wildcard), self.run_id))
        for r in hits:
            # one results row per brand: the verdict
            self.results.append((s.hostname, r.brand, r.score, r.outcome))
            for m in r.matches:
                # one matches row per detector that fired: the evidence
                self.matches.append((s.hostname, m.brand, m.detector, m.strength, m.evidence))

        # a host flagged for one brand and reviewed for another counts as flagged
        return "flag" if any(r.outcome == "flag" for r in hits) else "review"

    def maybe_flush(self) -> int:
        """Called on every message by the loop; only writes once `every` seconds have passed."""
        if self.clock() - self.last_flush >= self.every:
            return self.flush()
        return 0

    def flush(self) -> int:
        """Write everything pending in one transaction. Returns how many hostnames were written."""
        n = len(self.domains)
        # `with self.conn:` is a transaction: it commits if the block finishes,
        # and rolls back (writes nothing) if any statement raises an error
        with self.conn:
            # INSERT OR IGNORE: if the key already exists (host seen again after the
            # dedupe window), skip the row, so the first sighting is the one kept.
            # The ? placeholders let sqlite3 insert the values safely: a hostname containing
            # a quote can't break the SQL (never build SQL with f-strings).
            self.conn.executemany(
                "INSERT OR IGNORE INTO domains (hostname, seen_at, cert_issued_at, issuer, ct_log, wildcard, run_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)", self.domains)
            self.conn.executemany(
                "INSERT OR IGNORE INTO results (hostname, brand, score, outcome) VALUES (?, ?, ?, ?)",
                self.results)
            self.conn.executemany(
                "INSERT OR IGNORE INTO matches (hostname, brand, detector, strength, evidence)"
                " VALUES (?, ?, ?, ?, ?)", self.matches)
        # only cleared after a successful commit: if the commit failed, the rows are kept
        self.domains, self.results, self.matches = [], [], []
        self.last_flush = self.clock()
        return n