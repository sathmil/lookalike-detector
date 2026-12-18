package com.lookalike.api;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/**
 * Runs the real SQL on a real Postgres. Needs Docker: it starts an empty, throwaway
 * database and deletes it afterwards, so your real rows are never touched.
 * Each test is undone when it ends, so the tests can't affect each other.
 */
@JdbcTest
@Testcontainers
@Import(FlagRepository.class)
class FlagRepositoryTest {

    // same Postgres version and same table file as compose.yaml
    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16")
            .withCopyFileToContainer(
                    MountableFile.forHostPath("../db/postgres/V1__flagged_domains.sql"),
                    "/docker-entrypoint-initdb.d/V1__flagged_domains.sql");

    @Autowired FlagRepository flags;
    @Autowired JdbcClient db;

    private void saveFlag(String hostname) {
        db.sql("INSERT INTO flagged_domains (hostname, score) VALUES (?, 0.9)").param(hostname).update();
        saveReason(hostname, "paypal", 0.9);
    }

    private void saveReason(String hostname, String brand, double strength) {
        db.sql("INSERT INTO flag_reasons (hostname, brand, detector, strength, evidence) VALUES (?, ?, 'test', ?, ?)")
                .params(hostname, brand, strength, "looks like " + brand).update();
    }

    @Test
    void returnsEveryReasonStrongestFirst() {
        saveFlag("evil.com");
        saveReason("evil.com", "apple", 1.0);
        assertEquals(new Verdict(true, "evil.com", 0.9, List.of(
                new Verdict.Reason("apple", "looks like apple"),
                new Verdict.Reason("paypal", "looks like paypal"))), flags.find("evil.com"));
    }

    @Test
    void aFlagCoversNamesBeneathItButNotAboveIt() {
        saveFlag("bad.host.com");
        assertEquals("bad.host.com", flags.find("login.bad.host.com").matched());
        assertFalse(flags.find("host.com").flagged());
        assertFalse(flags.find("other.host.com").flagged());
    }

    @Test
    void theMostSpecificFlagWins() {
        saveFlag("evil.com");
        saveFlag("login.evil.com");
        Verdict v = flags.find("a.login.evil.com");
        assertEquals("login.evil.com", v.matched());
        assertEquals(1, v.reasons().size());        // only that name's reasons, not evil.com's too
    }

    @Test
    void wwwAndTheBareNameAreTheSameSite() {
        saveFlag("www.evil.com");
        assertEquals("www.evil.com", flags.find("evil.com").matched());
    }

    @Test
    void aClearedFalseAlarmIsNotFlagged() {
        saveFlag("fine.com");
        db.sql("UPDATE flagged_domains SET cleared_at = now() WHERE hostname = 'fine.com'").update();
        assertFalse(flags.find("fine.com").flagged());
    }

    @Test
    void pingWorksWhenTheDatabaseIsUp() {
        assertDoesNotThrow(flags::ping);
    }
}