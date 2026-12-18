"""Tests for the live worker's saving rules. Postgres is faked, so these run without Docker."""

import pytest

psycopg = pytest.importorskip("psycopg")

from detector import worker
from detector.ingest import RecentSet, process
from detector.pipeline import load_brands
from detector.worker import LiveStats, PgWriter


class FakeConn:
    closed = False

    def close(self):
        self.closed = True


class FakeDB:
    """Stands in for save_flag(). `down` = unreachable; `bad` = hostnames it refuses."""

    def __init__(self):
        self.saved, self.down, self.bad = [], False, set()

    def connect(self):
        if self.down:
            raise psycopg.OperationalError("connection refused")
        return FakeConn()

    def save_flag(self, conn, s, results):
        if self.down:
            raise psycopg.OperationalError("server closed the connection")
        if s.hostname in self.bad:
            raise psycopg.DataError("bad value")
        self.saved.append(s.hostname)


@pytest.fixture
def db(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(worker, "connect", fake.connect)
    monkeypatch.setattr(worker, "save_flag", fake.save_flag)
    return fake


def feed(writer, stats, *hosts):
    msg = {"message_type": "certificate_update", "data": {"leaf_cert": {"all_domains": list(hosts)}}}
    process(msg, load_brands(), RecentSet(), writer, stats)


def test_only_flags_are_saved_but_everything_is_counted(db):
    writer, stats = PgWriter(FakeConn()), LiveStats()
    feed(writer, stats, "paypal-login.com", "paypal.my-blog.net", "example.com")
    writer.flush()
    stats.flush()
    assert db.saved == ["paypal-login.com"]
    assert (stats.totals["flagged"], stats.totals["reviewed"], stats.totals["hostnames"]) == (1, 1, 3)


def test_flags_wait_out_a_database_outage(db):
    writer, stats = PgWriter(FakeConn()), LiveStats()
    db.down = True
    feed(writer, stats, "paypal-login.com")
    writer.flush()                                  # the save fails
    feed(writer, stats, "netflix-login.com")
    writer.flush()                                  # reconnecting fails too
    assert db.saved == [] and len(writer.pending) == 2

    db.down = False
    writer.flush()                                  # back up: reconnects and saves both, in order
    assert db.saved == ["paypal-login.com", "netflix-login.com"] and writer.pending == []


def test_one_bad_row_does_not_block_the_rest(db):
    db.bad = {"paypal-login.com"}
    writer = PgWriter(FakeConn())
    feed(writer, LiveStats(), "paypal-login.com", "netflix-login.com")
    writer.flush()
    assert db.saved == ["netflix-login.com"] and writer.pending == []