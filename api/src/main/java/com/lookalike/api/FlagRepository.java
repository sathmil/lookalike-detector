package com.lookalike.api;

import java.util.List;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

/** All the SQL lives here. The API only reads; the Python worker does the writing. */
@Repository
class FlagRepository {

    private record Row(String hostname, double score, String brand, String evidence) {}

    private final JdbcClient db;

    FlagRepository(JdbcClient db) {
        this.db = db;
    }

    Verdict find(String host) {
        // :names is a placeholder: the values are sent separately, so they can never run as SQL.
        // The longest match comes first because it is the most specific one.
        List<Row> rows = db.sql("""
                SELECT f.hostname, f.score, r.brand, r.evidence
                FROM flagged_domains f
                JOIN flag_reasons r ON r.hostname = f.hostname
                WHERE f.hostname IN (:names) AND f.cleared_at IS NULL
                ORDER BY length(f.hostname) DESC, f.hostname, r.strength DESC, r.brand
                """)
                .param("names", Hostnames.candidates(host))
                .query(Row.class)
                .list();
        if (rows.isEmpty()) {
            return Verdict.NOT_FLAGGED;
        }
        Row best = rows.get(0);
        List<Verdict.Reason> reasons = rows.stream()
                .filter(r -> r.hostname().equals(best.hostname()))
                .map(r -> new Verdict.Reason(r.brand(), r.evidence()))
                .toList();
        return new Verdict(true, best.hostname(), best.score(), reasons);
    }

    /** The cheapest possible query: throws an error if the database can't be reached. */
    void ping() {
        db.sql("SELECT 1").query(Integer.class).single();
    }
}