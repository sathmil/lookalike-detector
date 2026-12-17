"""Tests for scripts/analyze.py: the statistics behind every precision number."""

import collections
import importlib.util
from pathlib import Path

# scripts/ isn't a package, so load analyze.py straight from its file
_spec = importlib.util.spec_from_file_location(
    "analyze", Path(__file__).resolve().parents[1] / "scripts" / "analyze.py")
analyze = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(analyze)


def test_wilson_matches_known_value():
    """21 of 200: the baseline headline count. Interval checked against the textbook formula."""
    lo, hi = analyze.wilson(21, 200)
    assert round(lo, 4) == 0.0697 and round(hi, 4) == 0.1552


def test_wilson_stays_inside_0_and_1():
    """The reason to use Wilson: zero or all successes still give a sensible interval."""
    assert analyze.wilson(0, 10)[0] == 0.0 and analyze.wilson(0, 10)[1] > 0
    assert analyze.wilson(10, 10)[1] == 1.0 and analyze.wilson(10, 10)[0] < 1
    assert analyze.wilson(0, 0) == (0.0, 0.0)


def test_precision_range_counts_uncertain_both_ways():
    """Low bound counts uncertain as wrong (n = all); high bound leaves it out."""
    counts = collections.Counter(malicious=2, impersonation=8, legitimate=30, uncertain=10)
    rows = {(r["precision"], r["bound"][:3]): r for r in analyze.precision_rows("flag", counts)}
    assert (rows[("headline", "low")]["correct"], rows[("headline", "low")]["n"]) == (10, 50)
    assert (rows[("headline", "hig")]["correct"], rows[("headline", "hig")]["n"]) == (10, 40)
    assert rows[("strict", "low")]["value"] == 0.04          # 2 / 50
    assert rows[("strict", "hig")]["value"] == 0.05          # 2 / 40



def _rows(group, low, high):
    """Minimal precision rows: (value, ci95_low, ci95_high) for the low and high bounds."""
    return [{"group": group, "precision": "headline", "bound": "low (uncertain = wrong)",
             "value": low[0], "ci95_low": low[1], "ci95_high": low[2]},
            {"group": group, "precision": "headline", "bound": "high (uncertain left out)",
             "value": high[0], "ci95_low": high[1], "ci95_high": high[2]}]


def test_compare_needs_worst_after_above_best_before():
    """The pre-registered rule: run 3's lowest bound must clear run 2's highest (18.67%)."""
    before = _rows("flag", (0.105, 0.0697, 0.1552), (0.1273, 0.0848, 0.1867))
    assert analyze.compare(before, _rows("flag", (0.5, 0.19, 0.6), (0.6, 0.5, 0.7)))["improved"]
    assert not analyze.compare(before, _rows("flag", (0.5, 0.18, 0.6), (0.6, 0.5, 0.7)))["improved"]


def test_population_leaves_out_wildcard_hosts_and_counts_reviews_once():
    from detector.store import init_db
    conn = init_db(":memory:")
    hosts = [("a.ph", "flag"), ("b.com", "flag"), ("b.com", "review"), ("c.com", "review"), ("d.ph", "review")]
    for h, outcome in hosts:
        conn.execute("INSERT OR IGNORE INTO domains (hostname, seen_at, run_id) VALUES (?, 't', 3)", (h,))
        conn.execute("INSERT INTO results (hostname, brand, score, outcome) VALUES (?, ?, 0.9, ?)",
                     (h, outcome + h, outcome))
    assert analyze.population(conn, 3)["dns_checked"] is False     # no DNS check: nothing removed
    for h, status in [("a.ph", "wildcard"), ("b.com", "registered"), ("c.com", "registered"), ("d.ph", "wildcard")]:
        conn.execute("INSERT INTO dns (hostname, status, checked_at) VALUES (?, ?, 't')", (h, status))
    pop = analyze.population(conn, 3)
    assert (pop["flag_pool"], pop["flags_removed_by_dns"]) == (1, 1)        # b.com kept, a.ph removed
    assert (pop["review_pool"], pop["reviews_removed_by_dns"]) == (1, 1)    # b.com was flagged: not a review