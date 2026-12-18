"""
Live worker: CT stream -> detect() -> Postgres. Runs until you stop it.

Run: PYTHONPATH=src python -m detector.worker

Uses the same stream, dedupe and detection code as ingest.py. Only the saving differs:
ingest.py records research runs in SQLite, this keeps the live list the API reads.
"""

import argparse
import asyncio
import sys
import time

import psycopg

from .ingest import DEFAULT_URL, RecentSet, Sighting, Stats, stream
from .pgstore import connect, save_flag
from .pipeline import load_brands
from .types import Result


class PgWriter:
    """Holds new flags in memory and saves them to Postgres every `every` seconds.

    If Postgres is down, flags wait in memory and are saved once it's back, so a short
    outage loses nothing. Same three methods as ingest.Writer, so stream() can use either.
    """

    def __init__(self, conn: psycopg.Connection, every: float = 5.0, clock=time.monotonic):
        self.conn = conn
        self.every = every
        self.clock = clock                          # a parameter so tests don't have to wait
        self.last_flush = clock()
        self.pending: list[tuple[Sighting, dict[str, Result]]] = []

    def add(self, s: Sighting, results: dict[str, Result]) -> str | None:
        """Queue a flagged hostname. Returns the worst outcome, so the stats can count it."""
        outcomes = {r.outcome for r in results.values()}
        if "flag" in outcomes:
            self.pending.append((s, results))
            return "flag"
        return "review" if "review" in outcomes else None      # counted, not saved

    def maybe_flush(self) -> None:
        """Called on every message; only saves once `every` seconds have passed."""
        if self.clock() - self.last_flush >= self.every:
            self.flush()

    def flush(self) -> None:
        """Save everything waiting. Each flag leaves the list only after it's saved."""
        self.last_flush = self.clock()
        try:
            if self.pending and self.conn.closed:
                self.conn = connect()               # the connection broke earlier: open a new one
            while self.pending:
                s, results = self.pending[0]
                try:
                    save_flag(self.conn, s, results)
                except psycopg.OperationalError:
                    raise                           # the database is unreachable: handled below
                except psycopg.Error as e:
                    # this one row is bad: skip it, so it can't block every flag behind it
                    print(f"could not save {s.hostname!r}: {e}", file=sys.stderr)
                self.pending.pop(0)
        except psycopg.OperationalError as e:
            self.conn.close()
            reason = str(e).strip().splitlines()[0]
            print(f"database unavailable ({reason}); {len(self.pending)} flags waiting", file=sys.stderr)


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

    # connect before starting: a wrong password should fail now, not at the first flag
    writer = PgWriter(connect())
    stats = LiveStats()
    started = time.monotonic()
    try:
        asyncio.run(stream(args.url, args.minutes, load_brands(), RecentSet(), writer, stats))
    except KeyboardInterrupt:
        print("stopped (Ctrl+C)", file=sys.stderr)

    elapsed = time.monotonic() - started
    t = stats.totals
    print(f"{elapsed / 60:.1f} min: {t['hostnames']:,} hostnames ({t['hostnames'] / elapsed:,.0f}/s), "
          f"{t['flagged']} flags, {len(writer.pending)} not saved")


if __name__ == "__main__":
    main()