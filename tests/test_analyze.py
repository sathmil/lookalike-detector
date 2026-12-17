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
