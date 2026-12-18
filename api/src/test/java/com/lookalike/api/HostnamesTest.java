package com.lookalike.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HostnamesTest {

    @Test
    void cleansCaseSpacesAndTheFinalDot() {
        assertEquals("paypal-login.com", Hostnames.clean("  PayPal-Login.com. "));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "localhost", "https://example.com/page", "a..com", "example.com'; DROP TABLE x"})
    void rejectsThingsThatAreNotHostnames(String raw) {
        assertNull(Hostnames.clean(raw));
    }

    @Test
    void looksForTheNameItsWwwVersionAndItsParents() {
        assertEquals(List.of("a.b.evil.com", "www.a.b.evil.com", "b.evil.com", "evil.com"),
                Hostnames.candidates("a.b.evil.com"));
    }
}