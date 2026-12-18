"""
Live worker: CT stream -> detect() -> DNS check -> Postgres. Runs until you stop it.

Run: PYTHONPATH=src python -m detector.worker

Uses the same stream, dedupe and detection code as ingest.py. Only the saving differs:
ingest.py records research runs in SQLite, this keeps the live list the API reads.
"""

import argparse
import asyncio
import shutil
import sys
import time
from concurrent.futures import Future, ThreadPoolExecutor

import psycopg

from .dnscheck import is_unregistered
from .ingest import DEFAULT_URL, RecentSet, Sighting, Stats, stream
from .pgstore import connect, save_flag
from .pipeline import load_brands
from .types import Result


class PgWriter:
    """DNS-checks new flags, then saves the real ones to Postgres every `every` seconds.

    DNS can take seconds to answer, so checks run in background threads while the stream
    keeps going. A flag is saved at the first flush after its check finishes.

    If Postgres is down, flags wait in memory and are saved once it's back, so a short
    outage loses nothing. Same three methods as ingest.Writer, so stream() can use either.
    """

    def __init__(self, conn: psycopg.Connection, every: float = 5.0, clock=time.monotonic):
        self.conn = conn
        self.every = every
        self.clock = clock                          # a parameter so tests don't have to wait
        self.last_flush = clock()
        self.pool = ThreadPoolExecutor(4)           # up to 4 DNS checks at once
        # each flag waits here with its DNS check: a Future is an answer that arrives later
        self.pending: list[tuple[Sighting, dict[str, Result], Future]] = []
        self.saved = 0
        self.unregistered = 0                       # dropped: nobody owns the name

    def add(self, s: Sighting, results: dict[str, Result]) -> str | None:
        """Queue a flagged hostname. Returns the worst outcome, so the stats can count it."""
        outcomes = {r.outcome for r in results.values()}
        if "flag" in outcomes:
            self.pending.append((s, results, self.pool.submit(is_unregistered, s.hostname)))
            return "flag"
        return "review" if "review" in outcomes else None      # counted, not saved

    def maybe_flush(self) -> None:
        """Called on every message; only saves once `every` seconds have passed."""
        if self.clock() - self.last_flush >= self.every:
            self.flush()

    def flush(self) -> None:
        """Save every flag whose DNS check is done. Each leaves the list only after it's handled."""
        self.last_flush = self.clock()
        try:
            if self.pending and self.conn.closed:
                self.conn = connect()               # the connection broke earlier: open a new one
            for item in list(self.pending):         # a copy, because the loop removes items
                s, results, dns = item
                if not dns.done():
                    continue                        # still checking: look again next time
                if dns.result():
                    self.unregistered += 1
                else:
                    try:
                        save_flag(self.conn, s, results)
                        self.saved += 1
                    except psycopg.OperationalError:
                        raise                       # the database is unreachable: handled below
                    except psycopg.Error as e:
                        # this one row is bad: skip it, so it can't block every flag behind it
                        print(f"could not save {s.hostname!r}: {e}", file=sys.stderr)
                self.pending.remove(item)
        except psycopg.OperationalError as e:
            self.conn.close()
            reason = str(e).strip().splitlines()[0]
            print(f"database unavailable ({reason}); {len(self.pending)} flags waiting", file=sys.stderr)

    def close(self) -> None:
        """On the way out: let the running DNS checks finish, then save what's left."""
        self.pool.shutdown(wait=True)
        self.flush()


class LiveStats(Stats):
    """The same counters as a research run, but only printed, never stored."""

    def __init__(self, every: float = 60.0, clock=time.monotonic):
        super().__init__(conn=None, run_id=0, every=every, clock=clock)

    def flush(self) -> None:
        for k in self.counts:
            self.totals[k] += self.counts[k]
            self.counts[k] = 0
        self.last_flush = self.clock()


def main() -> None:
    p = argparse.ArgumentParser(description="Save lookalike domains to Postgres as they appear.")
    p.add_argument("--minutes", type=float, default=None, help="stop after this long (default: run until Ctrl+C)")
    p.add_argument("--url", default=DEFAULT_URL, help="certstream websocket URL")
    args = p.parse_args()

    # check what we need before starting: better to fail now than at the first flag
    if shutil.which("dig") is None:
        sys.exit("the DNS check needs the 'dig' command, which isn't installed")
    writer = PgWriter(connect())
    stats = LiveStats()
    started = time.monotonic()
    try:
        asyncio.run(stream(args.url, args.minutes, load_brands(), RecentSet(), writer, stats))
    except KeyboardInterrupt:
        print("stopped (Ctrl+C)", file=sys.stderr)
    elapsed = time.monotonic() - started
    writer.close()

    t = stats.totals
    print(f"{elapsed / 60:.1f} min: {t['hostnames']:,} hostnames ({t['hostnames'] / elapsed:,.0f}/s), "
          f"{t['flagged']} flags: {writer.saved} saved, "
          f"{writer.unregistered} unregistered, {len(writer.pending)} not saved")


if __name__ == "__main__":
    main()