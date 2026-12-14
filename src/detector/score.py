"""M2 — YOURS TO WRITE.

Combine one brand's matches into a Result.
Spec v1: score = strongest match + small bonus when two detectors agree;
flag >= 0.8, review 0.5-0.8, ignore < 0.5 (starting guesses; tune in M4 on validation data only).
An allowlist match means outcome "ignore" regardless of other matches.
"""

from .types import Match, Result

FLAG_AT = 0.8
REVIEW_AT = 0.5


def score(brand: str, matches: list[Match]) -> Result:
    raise NotImplementedError("M2: write score()")
