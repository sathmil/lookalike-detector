"""M1 checks for normalize(), from tests/normalize_cases.json.  Run: pytest -k normalize"""

import json
from pathlib import Path

import pytest

from detector.normalize import normalize

DATA = json.loads((Path(__file__).parent / "normalize_cases.json").read_text())
FIELDS = ["unicode", "registrable_label", "suffix", "subdomains", "had_punycode", "wildcard"]


@pytest.mark.parametrize("case", DATA["cases"], ids=[c["input"] for c in DATA["cases"]])
def test_normalize(case):
    n = normalize(case["input"])
    assert n is not None
    for f in FIELDS:
        assert getattr(n, f) == case[f], f"{f}: got {getattr(n, f)!r}, expected {case[f]!r}"


@pytest.mark.parametrize("raw", DATA["junk"], ids=[repr(j) for j in DATA["junk"]])
def test_normalize_junk(raw):
    assert normalize(raw) is None
