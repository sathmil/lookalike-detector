"""
Tests for ingest.py. 

Run: PYTHONPATH=src pytest tests/test_ingest.py -v
"""

from detector.ingest import parse_message, RecentSet, Sighting, Writer
from detector.pipeline import detect
from detector.store import init_db

# A message shaped like the real lite stream (copied from a live peek, trimmed).
# The timestamps are the real values from that message.
MSG = {
    "message_type": "certificate_update",
    "data": {
        "update_type": "X509LogEntry",
        "seen": 1797439966.907,
        "source": {"name": "Sectigo Tiger2027h1"},
        "leaf_cert": {
            "all_domains": ["Example.com", "*.example.com", "www.example.com"],
            "not_before": 1797428468,
            "issuer": {"O": "Let's Encrypt", "CN": "R12"},
        },
    },
}


def test_parse_merges_wildcard_and_keeps_cert_details():
    s = parse_message(MSG)
    # "Example.com" and "*.example.com" collapse into one lowercased "example.com";
    # "www.example.com" is a different hostname, so it stays separate.
    assert [x.hostname for x in s] == ["example.com", "www.example.com"]
    
    # the merged one remembers that a wildcard form was present; www never had one
    assert s[0].wildcard is True and s[1].wildcard is False

    # certificate details are copied onto each Sighting
    assert s[0].issuer == "Let's Encrypt"
    assert s[0].ct_log == "Sectigo Tiger2027h1"

    # Unix timestamps are converted to UTC ISO 8601 strings
    assert s[0].cert_issued_at == "2026-12-16T13:41:08+00:00"
    assert s[0].seen_at == "2026-12-16T16:52:46+00:00"


def test_parse_skips_non_certificate_messages():
    # heartbeat messages are not certificate updates, so they give no hostnames (nothing to process).
    assert parse_message({"message_type": "heartbeat"}) == []


def test_parse_survives_missing_fields():
    # malformed message does not crash; hostname processed, missing details become None
    s = parse_message({"message_type": "certificate_update", "data": {"leaf_cert": {"all_domains": ["a.com"]}}})
    assert s[0].hostname == "a.com" and s[0].issuer is None and s[0].cert_issued_at is None

class FakeClock:
    """A clock the test controls: set .t to jump forward in time instantly."""
    def __init__(self):
        self.t = 0.0
    def __call__(self):        # lets RecentSet call it like time.monotonic()
        return self.t


def test_recent_repeat_is_seen():
    """First sighting is new; the same host right after is a repeat."""
    r = RecentSet(window=300, clock=FakeClock())
    assert r.seen("a.com") is False
    assert r.seen("a.com") is True
    assert r.seen("b.com") is False      # a different host is still new


def test_survives_one_rotation():
    """No cliff: a host from the previous generation is still remembered after a rotation."""
    clock = FakeClock()
    r = RecentSet(window=300, clock=clock)
    r.seen("a.com")
    clock.t = 301                         # one rotation: a.com moves to `previous`
    assert r.seen("a.com") is True


def test_forgotten_after_two_rotations():
    """After two rotations the host is gone, so memory doesn't grow forever."""
    clock = FakeClock()
    r = RecentSet(window=300, clock=clock)
    r.seen("a.com")
    clock.t = 301
    r.seen("b.com")                       # rotation 1: a.com -> previous
    clock.t = 602
    r.seen("c.com")                       # rotation 2: a.com thrown away
    assert r.seen("a.com") is False


def test_refresh_keeps_frequent_hosts():
    """A host seen again from `previous` is copied forward, so it survives the next rotation."""
    clock = FakeClock()
    r = RecentSet(window=300, clock=clock)
    r.seen("a.com")
    clock.t = 301
    assert r.seen("a.com") is True        # found in previous -> copied into current
    clock.t = 602
    assert r.seen("a.com") is True        # still remembered thanks to the refresh


def test_long_gap_clears_everything():
    """If no calls happen for over two windows (stream down), both generations are stale."""
    clock = FakeClock()
    r = RecentSet(window=300, clock=clock)
    r.seen("a.com")
    clock.t = 700
    assert r.seen("a.com") is False
    assert len(r) == 1                    # only the a.com just added

def _sighting(host):
    """A Sighting with fixed fake certificate details, for writer tests."""
    return Sighting(host, False, "2026-12-16T16:52:46+00:00", "2026-12-16T13:41:08+00:00",
                    "Let's Encrypt", "Sectigo Tiger2027h1")


def _count(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_writer_stores_flag_with_details():
    """A flagged host writes one domains row, one results row and one matches row per detector."""
    conn = init_db(":memory:")
    w = Writer(conn, run_id=1, clock=FakeClock())
    assert w.add(_sighting("paypal-login.com"), detect("paypal-login.com")) == "flag"
    assert w.flush() == 1
    assert conn.execute("SELECT issuer, run_id FROM domains").fetchone() == ("Let's Encrypt", 1)
    assert conn.execute("SELECT brand, outcome FROM results").fetchone() == ("paypal", "flag")
    assert _count(conn, "matches") == 2          # brand_words + typos


def test_writer_skips_ignore_and_no_match():
    """Allowlisted (ignore) and unmatched hosts are never stored."""
    conn = init_db(":memory:")
    w = Writer(conn, run_id=1, clock=FakeClock())
    assert w.add(_sighting("paypal.com"), detect("paypal.com")) is None
    assert w.add(_sighting("example.com"), detect("example.com")) is None
    w.flush()
    assert _count(conn, "domains") == 0


def test_writer_returns_review():
    """A review-only host is stored and reported as "review"."""
    conn = init_db(":memory:")
    w = Writer(conn, run_id=1, clock=FakeClock())
    assert w.add(_sighting("paypal.my-blog.net"), detect("paypal.my-blog.net")) == "review"


def test_writer_waits_for_interval():
    """Nothing is written until `every` seconds pass; then maybe_flush writes the batch."""
    clock = FakeClock()
    conn = init_db(":memory:")
    w = Writer(conn, run_id=1, every=5.0, clock=clock)
    w.add(_sighting("paypal-login.com"), detect("paypal-login.com"))
    assert w.maybe_flush() == 0 and _count(conn, "domains") == 0   # too soon
    clock.t = 5.0
    assert w.maybe_flush() == 1 and _count(conn, "domains") == 1   # interval reached


def test_writer_ignores_repeat_hostname():
    """The same host written twice (back after the dedupe window) keeps one row per table."""
    conn = init_db(":memory:")
    w = Writer(conn, run_id=1, clock=FakeClock())
    for _ in range(2):
        w.add(_sighting("paypal-login.com"), detect("paypal-login.com"))
        w.flush()
    assert (_count(conn, "domains"), _count(conn, "results"), _count(conn, "matches")) == (1, 1, 2)