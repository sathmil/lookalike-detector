"""Tests for saving flags to Postgres. They need a real one: docker compose up -d --wait

Each test builds the tables in its own temporary schema (a folder for tables) and undoes
everything at the end, so your real rows are never touched.
"""

import os
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from detector.ingest import Sighting
from detector.pgstore import connect, save_flag
from detector.pipeline import detect
from detector.types import Match, Result

SCHEMA = Path(__file__).resolve().parents[1] / "db" / "postgres" / "V1__flagged_domains.sql"


@pytest.fixture
def conn():
    try:
        c = connect()
    except psycopg.OperationalError:
        if os.environ.get("CI"):
            raise                               # on GitHub a skipped test would look like a pass
        pytest.skip("Postgres isn't running (docker compose up -d --wait)")
    c.autocommit = False                        # one big transaction, undone below
    c.execute("CREATE SCHEMA pgstore_test")
    c.execute("SET LOCAL search_path TO pgstore_test")
    c.execute(SCHEMA.read_text())
    yield c
    c.rollback()
    c.close()


def sighting(hostname):
    return Sighting(hostname, False, "2026-12-17T14:00:00+00:00", "2026-12-17T13:00:00+00:00",
                    "Let's Encrypt", "test log")


def flag(score, *detectors):
    return {"paypal": Result("paypal", score, "flag",
                             [Match("paypal", d, score, f"{d} fired") for d in detectors])}


def test_flag_is_saved_with_its_reasons(conn):
    host = "paypa1-login.com"
    assert save_flag(conn, sighting(host), detect(host))
    assert conn.execute("SELECT hostname, issuer FROM flagged_domains").fetchall() == [(host, "Let's Encrypt")]
    assert ("paypal",) in conn.execute("SELECT brand FROM flag_reasons").fetchall()


def test_review_is_not_saved(conn):
    assert not save_flag(conn, sighting("googel.com"), detect("googel.com"))
    assert conn.execute("SELECT count(*) FROM flagged_domains").fetchone() == (0,)


def test_second_sighting_updates_instead_of_duplicating(conn):
    save_flag(conn, sighting("x.com"), flag(0.9, "typos", "brand_words"))
    conn.execute("UPDATE flagged_domains SET last_seen_at = '2026-01-01', updated_at = '2026-01-01'")

    save_flag(conn, sighting("x.com"), flag(0.9, "typos"))      # same score: seen again, verdict unchanged
    rows = conn.execute("SELECT last_seen_at = now(), updated_at = now() FROM flagged_domains").fetchall()
    assert rows == [(True, False)]
    assert conn.execute("SELECT detector FROM flag_reasons").fetchall() == [("typos",)]   # old reason gone

    save_flag(conn, sighting("x.com"), flag(1.0, "typos"))      # new score: the verdict changed
    assert conn.execute("SELECT updated_at = now() FROM flagged_domains").fetchone() == (True,)


def test_cleared_false_alarm_stays_cleared(conn):
    save_flag(conn, sighting("x.com"), flag(0.9, "typos"))
    conn.execute("UPDATE flagged_domains SET cleared_at = now()")
    save_flag(conn, sighting("x.com"), flag(0.9, "typos"))
    assert conn.execute("SELECT cleared_at IS NOT NULL FROM flagged_domains").fetchone() == (True,)


def test_failed_save_leaves_nothing_behind(conn):
    """The second write breaks a CHECK rule, so the first one must be undone too."""
    bad = {"paypal": Result("paypal", 0.9, "flag", [Match("paypal", "typos", 5.0, "strength over 1")])}
    with pytest.raises(psycopg.errors.CheckViolation):
        save_flag(conn, sighting("x.com"), bad)
    assert conn.execute("SELECT count(*) FROM flagged_domains").fetchone() == (0,)