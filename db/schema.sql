CREATE TABLE IF NOT EXISTS domains (
    hostname        TEXT PRIMARY KEY,
    seen_at         TEXT NOT NULL,      -- when our stream saw it (UTC, ISO 8601)
    cert_issued_at  TEXT,               -- certificate not_before (UTC, ISO 8601)
    issuer          TEXT,               -- issuing CA organization, e.g. "Let's Encrypt"
    ct_log          TEXT,               -- CT log it arrived from
    wildcard        INTEGER NOT NULL DEFAULT 0,
    run_id          INTEGER REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS matches (
    hostname   TEXT NOT NULL,
    brand      TEXT NOT NULL,
    detector   TEXT NOT NULL,
    strength   REAL NOT NULL,
    evidence   TEXT,
    UNIQUE (hostname, brand, detector)
);
CREATE TABLE IF NOT EXISTS results (
    hostname  TEXT NOT NULL,
    brand     TEXT NOT NULL,
    score     REAL NOT NULL,
    outcome   TEXT NOT NULL CHECK (outcome IN ('flag', 'review', 'ignore')),
    PRIMARY KEY (hostname, brand)
);

CREATE TABLE IF NOT EXISTS stage2 (
    hostname        TEXT PRIMARY KEY,
    feed_hits       TEXT,
    cert_age_hours  REAL,
    checked_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS labels (
    hostname      TEXT PRIMARY KEY,
    label         TEXT NOT NULL CHECK (label IN
                    ('malicious', 'impersonation', 'legitimate', 'parked', 'uncertain')),
    rule          TEXT NOT NULL,      -- which rule in docs/LABELING.md decided it, e.g. "I1"
    evidence_url  TEXT,               -- the one link that best supports the label
    labeler       TEXT NOT NULL,
    labeled_at    TEXT NOT NULL       -- UTC ISO; labels must be within 48 h of the run
);

CREATE TABLE IF NOT EXISTS junk (
    raw_input  TEXT,
    reason     TEXT NOT NULL,
    seen_at    TEXT NOT NULL
);

-- one row per ingest run: the denominator for every number you report
CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT NOT NULL,
    ended_at    TEXT,
    stream_url  TEXT NOT NULL,
    note        TEXT
);

-- counters per interval (deltas, not running totals: SUM() gives the run total)
CREATE TABLE IF NOT EXISTS stats (
    run_id      INTEGER NOT NULL REFERENCES runs(id),
    at          TEXT NOT NULL,          -- end of the interval (UTC, ISO 8601)
    certs       INTEGER NOT NULL,       -- certificate messages received
    hostnames   INTEGER NOT NULL,       -- hostnames received, duplicates included
    unique_new  INTEGER NOT NULL,       -- not seen in the last ~10 min window
    junk        INTEGER NOT NULL,
    flagged     INTEGER NOT NULL,
    reviewed    INTEGER NOT NULL
);

-- Filled after a run by python -m detector.dnscheck: is the hostname's domain registered?
CREATE TABLE IF NOT EXISTS dns (
    hostname    TEXT PRIMARY KEY,
    domain      TEXT,               -- registrable domain looked up; NULL for hosting platforms
    status      TEXT NOT NULL CHECK (status IN
                  ('registered', 'wildcard', 'gone', 'no_ns', 'unknown', 'platform')),
    detail      TEXT,               -- what DNS answered, e.g. "NS ns1.google.com."
    checked_at  TEXT NOT NULL
);