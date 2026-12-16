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
import asyncio
import json
import sys
import websockets
from .pipeline import detect
import argparse
from .pipeline import load_brands      # add load_brands to existing pipeline import
from .store import init_db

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

# the stats columns, in table order; one list so the counter names and the SQL can't drift apart
COUNTERS = ("certs", "hostnames", "unique_new", "junk", "flagged", "reviewed")


def _now_iso() -> str:
    """Current UTC time as ISO text, the format every time column uses."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def start_run(conn: sqlite3.Connection, stream_url: str, note: str | None = None) -> int:
    """Create this run's row in `runs` and return its id (1, 2, 3, ...)."""
    with conn:
        cur = conn.execute(
            "INSERT INTO runs (started_at, stream_url, note) VALUES (?, ?, ?)",
            (_now_iso(), stream_url, note))
    # lastrowid: the id SQLite just assigned (the AUTOINCREMENT column)
    return cur.lastrowid


def end_run(conn: sqlite3.Connection, run_id: int) -> None:
    """Stamp the finish time. A run with ended_at NULL crashed or is still running."""
    with conn:
        conn.execute("UPDATE runs SET ended_at = ? WHERE id = ?", (_now_iso(), run_id))


class Stats:
    """Counts what the run sees; writes one row of deltas to `stats` every `every` seconds.

    Deltas, not running totals: each row is just its own interval, so SUM() over a run
    gives the totals, and a crash never leaves a wrong number behind.
    """

    def __init__(self, conn: sqlite3.Connection, run_id: int, every: float = 60.0, clock=time.monotonic):
        self.conn = conn
        self.run_id = run_id
        self.every = every                          # seconds per stats row (60 = one per minute)
        self.clock = clock
        self.last_flush = clock()
        self.counts = dict.fromkeys(COUNTERS, 0)    # current interval only; reset after each row
        self.totals = dict.fromkeys(COUNTERS, 0)    # whole run, for the summary printed at the end

    def add(self, name: str, n: int = 1) -> None:
        """Bump one counter. A misspelled name raises KeyError instead of silently making a new counter."""
        self.counts[name] += n

    def maybe_flush(self) -> bool:
        """Called on every message by the loop; writes a row once `every` seconds have passed."""
        if self.clock() - self.last_flush >= self.every:
            self.flush()
            return True
        return False

    def flush(self) -> None:
        """Write the current interval as one row, add it to the totals, reset the interval."""
        # `at` is wall-clock time (for humans and charts); the interval timing above uses
        # the monotonic clock, which can't jump when the Mac adjusts its clock
        row = (self.run_id, _now_iso(), *(self.counts[k] for k in COUNTERS))
        with self.conn:
            self.conn.execute(
                f"INSERT INTO stats (run_id, at, {', '.join(COUNTERS)})"
                f" VALUES ({', '.join('?' * (len(COUNTERS) + 2))})", row)
        for k in COUNTERS:
            self.totals[k] += self.counts[k]
            self.counts[k] = 0
        self.last_flush = self.clock()

def process(msg: dict, brands: dict, recent: RecentSet, writer: Writer, stats: Stats) -> None:
    """Run one stream message through parse -> dedupe -> detect -> store, updating the counters.

    No network here on purpose: every rule that decides a number lives in this function,
    so it can be tested with fake messages.
    """
    if msg.get("message_type") == "certificate_update":
        stats.add("certs")                          # a certificate, even if it lists no names
    for s in parse_message(msg):
        stats.add("hostnames")                      # every name received, repeats included
        if recent.seen(s.hostname):
            continue                                # repeat within the window: count only
        stats.add("unique_new")
        try:
            results = detect(s.hostname, brands)
        except Exception as e:
            # one strange hostname must not kill an hour-long run: report it and move on
            print(f"detect failed on {s.hostname!r}: {e!r}", file=sys.stderr)
            continue
        if results is None:
            stats.add("junk")                       # normalize() rejected it
            continue
        outcome = writer.add(s, results)            # stores it only if flagged or reviewed
        if outcome == "flag":
            stats.add("flagged")
        elif outcome == "review":
            stats.add("reviewed")


async def stream(url: str, minutes: float | None, brands: dict,
                 recent: RecentSet, writer: Writer, stats: Stats) -> None:
    """Receive messages until `minutes` pass (None = until Ctrl+C), reconnecting on drops.

    Always saves what's pending on the way out, including on Ctrl+C.
    """
    deadline = time.monotonic() + minutes * 60 if minutes else None
    backoff = 1                                     # seconds to wait before reconnecting
    try:
        while deadline is None or time.monotonic() < deadline:
            try:
                # max_size: allow messages up to 16 MiB (certificates with hundreds of names)
                async with websockets.connect(url, ping_interval=30, max_size=2**24) as ws:
                    print(f"connected to {url}", file=sys.stderr)
                    backoff = 1                     # a good connection resets the wait
                    while deadline is None or time.monotonic() < deadline:
                        try:
                            # wait at most 5 s, so the deadline and flushes still happen
                            # even if the stream goes quiet
                            raw = await asyncio.wait_for(ws.recv(), timeout=5)
                        except TimeoutError:
                            raw = None
                        if raw is not None:
                            try:
                                msg = json.loads(raw)
                            except json.JSONDecodeError:
                                continue            # a corrupt message: skip it
                            process(msg, brands, recent, writer, stats)
                        writer.maybe_flush()
                        if stats.maybe_flush():
                            t = stats.totals        # one progress line per minute
                            print(f"{t['hostnames']:,} hostnames, {t['unique_new']:,} unique, "
                                  f"{t['flagged']} flagged, {t['reviewed']} reviewed, "
                                  f"{t['junk']:,} junk, {len(recent):,} in window", file=sys.stderr)
            except (OSError, TimeoutError, websockets.exceptions.WebSocketException) as e:
                # server down, connection dropped, or handshake refused: wait, then retry
                print(f"disconnected ({e!r}); retrying in {backoff}s", file=sys.stderr)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60)      # 1, 2, 4, ... capped at 60 s
    finally:
        # runs on normal finish, on errors, and on Ctrl+C (asyncio cancels the task,
        # and cancellation still runs finally blocks): nothing pending is lost
        writer.flush()
        stats.flush()

DEFAULT_URL = "ws://127.0.0.1:8080/"   # the lite stream: hostnames + issuer + issue time


def main() -> None:
    """Command line: PYTHONPATH=src python -m detector.ingest --minutes 60 --note "1h trial" """
    # argparse turns "--minutes 60" into args.minutes == 60.0, and makes --help for free
    p = argparse.ArgumentParser(description="Watch Certificate Transparency for lookalike domains.")
    p.add_argument("--minutes", type=float, default=None,
                   help="stop after this many minutes (default: run until Ctrl+C)")
    p.add_argument("--url", default=DEFAULT_URL, help="certstream websocket URL")
    p.add_argument("--db", default="data/detector.db", help="SQLite database file")
    p.add_argument("--note", default=None, help="saved with the run, e.g. '1h trial'")
    args = p.parse_args()

    conn = init_db(args.db)
    run_id = start_run(conn, args.url, args.note)
    brands = load_brands()                      # read brands.json once, not per hostname
    recent = RecentSet()
    writer = Writer(conn, run_id)
    stats = Stats(conn, run_id)
    print(f"run {run_id} started; writing to {args.db}", file=sys.stderr)

    started = time.monotonic()
    try:
        asyncio.run(stream(args.url, args.minutes, brands, recent, writer, stats))
    except KeyboardInterrupt:
        # Ctrl+C: stream()'s finally already saved everything, so this is a clean stop
        print("stopped early (Ctrl+C)", file=sys.stderr)
    # Only reached on a clean finish or Ctrl+C. Any other error skips this line,
    # so ended_at stays NULL: that's how you can tell a crashed run in the database.
    end_run(conn, run_id)
    elapsed = time.monotonic() - started

    t = stats.totals
    unique = t["unique_new"] or 1               # avoid dividing by zero on an empty run
    # the summary goes to stdout, progress went to stderr
    print(f"run {run_id}: {elapsed / 60:.1f} min")
    print(f"  certificates   {t['certs']:,}")
    print(f"  hostnames      {t['hostnames']:,}  ({t['hostnames'] / elapsed:,.0f}/s)")
    print(f"  unique         {t['unique_new']:,}  (not seen in the previous 5-10 min)")    
    print(f"  junk           {t['junk']:,}  ({t['junk'] / unique:.2%} of unique)")
    print(f"  flagged        {t['flagged']:,}  ({t['flagged'] / unique:.4%} of unique)")
    print(f"  reviewed       {t['reviewed']:,}  ({t['reviewed'] / unique:.4%} of unique)")


# runs main() only when started as a program (python -m detector.ingest),
# not when a test imports this file
if __name__ == "__main__":
    main()