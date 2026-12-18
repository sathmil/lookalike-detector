"""DNS check, run after an ingest run: is each stored hostname's domain actually registered?

Why: some registries answer for every name under their suffix, registered or not (a wildcard).
Every .ph name resolves to the same parking server, so a certificate authority can issue
certificates for names nobody registered. In run 2 that was 60 of 200 sampled flags.

Run after ingest:  PYTHONPATH=src python -m detector.dnscheck --run 3

Each registrable domain gets one status:
  registered  has NS records: someone registered it                                kept
  wildcard    no NS, resolves exactly like an invented name under the same suffix:
              the registry is answering, nobody registered it                      dropped from samples
  gone        no NS and no address: it existed when the cert was issued, but is
              now deleted or taken down (could be a phishing site that was removed) kept
  no_ns       no NS but its own address: not enough evidence                       kept
  unknown     a lookup failed or timed out                                         kept
  platform    hosting platform (pages.dev, vercel.app): customer names have no NS  kept, not checked

Only "wildcard" is dropped, and it needs positive evidence, so a timeout never hides an alert.
DNS is a snapshot of when the check ran, not of when the certificate was issued.
"""

import argparse
import re
import secrets
import sqlite3
import subprocess
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from . import normalize as _normalize
from .ingest import _now_iso
from .store import init_db

# lookup(record_type, name) -> list of answers ([] = none exist), or None if the lookup failed
Lookup = Callable[[str, str], list[str] | None]

RESOLVER = "1.1.1.1"   # a fixed public resolver: a home or office resolver may filter answers


def dig(rtype: str, name: str, resolver: str = RESOLVER) -> list[str] | None:
    """Ask one DNS question with the dig command.

    Reads the response status, not just the answers: an empty answer can mean "no such
    record" (NOERROR or NXDOMAIN, which is evidence) or "the server failed" (SERVFAIL, which isn't).
    """
    try:
        out = subprocess.run(["dig", f"@{resolver}", "+time=3", "+tries=2", "+noall", "+comments",
                              "+answer", rtype, name],
                             capture_output=True, text=True, errors="replace", timeout=20)
    except subprocess.TimeoutExpired:
        return None
    status = re.search(r"status: ([A-Z]+)", out.stdout)
    if out.returncode != 0 or status is None or status[1] not in ("NOERROR", "NXDOMAIN"):
        return None                         # timeout, SERVFAIL, REFUSED: no evidence either way
    answers = []
    for line in out.stdout.splitlines():
        parts = line.split()
        # answer lines look like: google.ph. 345600 IN NS ns1.google.com.
        if not line.startswith(";") and len(parts) >= 5 and parts[3] == rtype:
            answers.append(parts[4])
    return sorted(answers)


class Checker:
    """Classifies registrable domains. Looks up the invented name once per suffix."""

    def __init__(self, lookup: Lookup = dig, probe_label: str | None = None):
        self.lookup = lookup
        # a name nobody registered; random each run, so nobody could register it ahead of time
        self.probe_label = probe_label or f"zz-unregistered-probe-{secrets.token_hex(4)}"
        self.probes: dict[str, list[str] | None] = {}

    def probe(self, suffix: str) -> list[str] | None:
        """What the registry answers for a name that can't exist, e.g. zz-...-probe.ph."""
        if suffix not in self.probes:
            # two threads may both look up a new suffix: harmless, same answer
            answer = self.lookup("A", f"{self.probe_label}.{suffix}")
            if answer is None:
                return None                 # the lookup failed: don't remember it, try again next time
            self.probes[suffix] = answer
        return self.probes[suffix]

    def classify(self, domain: str, suffix: str) -> tuple[str, str]:
        """(status, detail) for one registrable domain, e.g. ("wildcard", "A 162.4.84.242, same as ...")."""
        ns = self.lookup("NS", domain)
        if ns is None:
            return "unknown", "NS lookup failed"
        if ns:
            return "registered", f"NS {ns[0]}"
        a = self.lookup("A", domain)
        if a is None:
            return "unknown", "A lookup failed"
        if not a:
            return "gone", "no NS, no address"
        invented = self.probe(suffix)
        if invented is None:
            return "unknown", "invented-name lookup failed"
        if a == invented:
            return "wildcard", f"A {', '.join(a)}, same as invented {self.probe_label}.{suffix}"
        return "no_ns", f"A {', '.join(a)}"

def is_unregistered(hostname: str, lookup: Lookup = dig, tries: int = 3, wait: float = 5.0) -> bool:
    """For the live worker: True only if DNS shows that nobody registered this hostname's domain.

    Retries when DNS doesn't answer. If it never does, returns False, so the flag is kept.
    """
    n = _normalize.normalize(hostname)
    if n is None or n.private_suffix:       # hosting platforms: customer names have no NS
        return False
    for attempt in range(tries):
        if attempt:
            time.sleep(wait)
        # a new Checker each time: the worker runs for weeks, so it shouldn't trust an old answer
        status, _ = Checker(lookup).classify(f"{n.registrable_label}.{n.suffix}", n.suffix)
        if status != "unknown":
            return status == "wildcard"
    return False


def check_run(conn: sqlite3.Connection, run_id: int, checker: Checker, workers: int = 8) -> Counter:
    """Check every flagged or reviewed hostname of one run; write one dns row per hostname."""
    hosts = [h for (h,) in conn.execute(
        "SELECT DISTINCT r.hostname FROM results r JOIN domains d USING (hostname) WHERE d.run_id = ?",
        (run_id,))]

    # one lookup per registrable domain, not per hostname (run 2: about 19,500 hosts, 3,200 domains)
    by_domain: dict[tuple[str, str], list[str]] = {}
    platform: list[str] = []
    for h in hosts:
        n = _normalize.normalize(h)
        if n is None:
            continue
        if n.private_suffix:
            platform.append(h)
        else:
            by_domain.setdefault((f"{n.registrable_label}.{n.suffix}", n.suffix), []).append(h)

    # DNS is mostly waiting on the network, so threads overlap the waits
    with ThreadPoolExecutor(workers) as pool:
        verdicts = dict(zip(by_domain, pool.map(lambda k: checker.classify(*k), by_domain)))

    now = _now_iso()
    rows = [(h, domain, status, detail, now)
            for (domain, suffix), (status, detail) in verdicts.items()
            for h in by_domain[(domain, suffix)]]
    rows += [(h, None, "platform", None, now) for h in platform]
    with conn:   # one transaction; REPLACE so a rerun updates the snapshot
        conn.executemany(
            "INSERT OR REPLACE INTO dns (hostname, domain, status, detail, checked_at)"
            " VALUES (?, ?, ?, ?, ?)", rows)
    return Counter(r[2] for r in rows)


def main() -> None:
    p = argparse.ArgumentParser(description="DNS-check every flagged or reviewed hostname of one run.")
    p.add_argument("--run", type=int, required=True, help="run id from the runs table")
    p.add_argument("--db", default="data/detector.db")
    p.add_argument("--workers", type=int, default=8, help="parallel DNS lookups")
    args = p.parse_args()

    counts = check_run(init_db(args.db), args.run, Checker(), args.workers)
    for status, n in counts.most_common():
        print(f"{status:<11} {n:>7,}")


if __name__ == "__main__":
    main()

"""
Why a separate step after the run, not inside ingest: detection handles about 5,500 hostnames a second, 
and a DNS lookup takes tens of milliseconds. Checking only the stored results afterward means one lookup 
per domain (3,200), in about a minute, and the ingest code stays the same.
"""