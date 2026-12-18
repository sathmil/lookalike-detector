"""
Saves flagged domains to Postgres, where the API can read them.

SQLite (store.py) is for research runs. Postgres is for the live service.
"""

import os

import psycopg

from .ingest import Sighting
from .types import Result

# Where the database is. The default is the local one from compose.yaml;
# a deployed worker sets DATABASE_URL instead, so no real password is ever in the code.
LOCAL_URL = "postgresql://lookalike:local-dev-only@127.0.0.1:5432/lookalike"


def connect(url: str | None = None) -> psycopg.Connection:
    """Open a connection. autocommit: nothing stays half-open between saves in a long-running worker."""
    return psycopg.connect(url or os.environ.get("DATABASE_URL", LOCAL_URL), autocommit=True)


def save_flag(conn: psycopg.Connection, s: Sighting, results: dict[str, Result]) -> bool:
    """Save one hostname and the reasons it was flagged. Returns False if no brand flagged it."""
    flagged = [r for r in results.values() if r.outcome == "flag"]
    if not flagged:
        return False
    score = max(r.score for r in flagged)       # flagged for two brands: keep the higher score

    # a transaction: both tables change together, or neither does
    with conn.transaction():
        # New hostname: insert a row. Already there (a "conflict"): update it instead.
        # cleared_at is left alone, so a false alarm a person cleared stays cleared.
        conn.execute(
            """
            INSERT INTO flagged_domains AS old (hostname, score, issuer, cert_issued_at)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (hostname) DO UPDATE SET
                last_seen_at = now(),
                updated_at   = CASE WHEN old.score <> EXCLUDED.score THEN now() ELSE old.updated_at END,
                score        = EXCLUDED.score
            """,
            (s.hostname, score, s.issuer, s.cert_issued_at))

        # replace the reasons, so ones that no longer apply don't stay behind
        conn.execute("DELETE FROM flag_reasons WHERE hostname = %s", (s.hostname,))
        for r in flagged:
            for m in r.matches:
                conn.execute(
                    "INSERT INTO flag_reasons (hostname, brand, detector, strength, evidence)"
                    " VALUES (%s, %s, %s, %s, %s)",
                    (s.hostname, m.brand, m.detector, m.strength, m.evidence))
    return True