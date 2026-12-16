"""Runs every case in tests/cases.json through detect().

Test ids start with the milestone, so you can run one milestone at a time:
    pytest -k M1      pytest -k M2      pytest -k M3        pytest -k M4      pytest -k M5
"""

import json
from pathlib import Path

import pytest

from detector.pipeline import detect

CASES = json.loads((Path(__file__).parent / "cases.json").read_text())["cases"]


def _id(c):
    return f"{c['milestone']}-{c['id']:02d}-{c['input'] or 'empty'}"


@pytest.mark.parametrize("case", CASES, ids=[_id(c) for c in CASES])
def test_case(case):
    results = detect(case["input"])

    if case["expected"] == "junk":
        assert results is None, "junk input should return None (and be logged)"
        return

    assert results is not None, "valid hostname was treated as junk"
    for brand in case["brands"]:
        outcome = results[brand].outcome if brand in results else "ignore"
        assert outcome == case["expected"], f"{brand}: got {outcome}, expected {case['expected']}"

        if case["expected"] in ("flag", "review"):
            fired = {m.detector for m in results[brand].matches}
            assert case["detector"] in fired, f"{brand}: expected {case['detector']} to fire, got {fired}"
