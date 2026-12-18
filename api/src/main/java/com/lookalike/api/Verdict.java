package com.lookalike.api;

import java.util.List;

/**
 * The API's answer. Spring turns it into JSON.
 * matched is the saved name that caused the warning: it can be a parent of the name asked about.
 */
record Verdict(boolean flagged, String matched, Double score, List<Reason> reasons) {

    record Reason(String brand, String evidence) {}

    static final Verdict NOT_FLAGGED = new Verdict(false, null, null, List.of());
}