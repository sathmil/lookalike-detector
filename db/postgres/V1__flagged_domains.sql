-- Flagged domains the API serves. One row per hostname.
CREATE TABLE flagged_domains (
    hostname        TEXT PRIMARY KEY CHECK (hostname = lower(hostname)),
    score           REAL NOT NULL CHECK (score BETWEEN 0 AND 1),
    issuer          TEXT,                                 -- certificate authority, e.g. "Let's Encrypt"
    cert_issued_at  TIMESTAMPTZ,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),   -- last change to the verdict, not last sighting
    cleared_at      TIMESTAMPTZ                           -- set by a person: false alarm, stop warning
);

-- Why it was flagged. One row per brand and detector, because one host can imitate two brands.
CREATE TABLE flag_reasons (
    hostname  TEXT NOT NULL REFERENCES flagged_domains (hostname) ON DELETE CASCADE,
    brand     TEXT NOT NULL,
    detector  TEXT NOT NULL,
    strength  REAL NOT NULL CHECK (strength BETWEEN 0 AND 1),
    evidence  TEXT NOT NULL,                              -- plain English, shown in the warning
    PRIMARY KEY (hostname, brand, detector)
);

-- "What changed since my last sync?"
CREATE INDEX flagged_domains_updated_at_idx ON flagged_domains (updated_at);