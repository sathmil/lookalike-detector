"""
Tests for ingest.py. 

Run: PYTHONPATH=src pytest tests/test_ingest.py -v
"""

from detector.ingest import parse_message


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