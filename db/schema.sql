CREATE TABLE IF NOT EXISTS domains (
    hostname        TEXT PRIMARY KEY,
    seen_at         TEXT NOT NULL,
    cert_issued_at  TEXT,
    wildcard        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS matches (
    hostname   TEXT NOT NULL,
    brand      TEXT NOT NULL,
    detector   TEXT NOT NULL,
    strength   REAL NOT NULL,
    evidence   TEXT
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
    label         TEXT NOT NULL CHECK (label IN ('malicious', 'legitimate', 'parked', 'uncertain')),
    rule          TEXT NOT NULL,
    evidence_url  TEXT,
    labeler       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS junk (
    raw_input  TEXT,
    reason     TEXT NOT NULL,
    seen_at    TEXT NOT NULL
);
