package com.lookalike.api;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Cleans up a hostname and works out which saved names would match it. */
final class Hostnames {

    // two or more parts separated by dots, each 1 to 63 letters, digits, hyphens or underscores
    private static final Pattern VALID = Pattern.compile("[a-z0-9_-]{1,63}(\\.[a-z0-9_-]{1,63})+");

    private Hostnames() {}

    /** Lowercase, no spaces around it, no dot at the end. Returns null if it isn't a hostname. */
    static String clean(String raw) {
        if (raw == null) {
            return null;
        }
        String host = raw.strip().toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        return host.length() <= 253 && VALID.matcher(host).matches() ? host : null;
    }

    /**
     * The name itself, its www. version, and every parent with at least two parts.
     * a.b.evil.com gives a.b.evil.com, www.a.b.evil.com, b.evil.com, evil.com.
     */
    static List<String> candidates(String host) {
        List<String> names = new ArrayList<>(List.of(host, "www." + host));
        String parent = host.substring(host.indexOf('.') + 1);
        while (parent.contains(".")) {
            names.add(parent);
            parent = parent.substring(parent.indexOf('.') + 1);
        }
        return names;
    }
}