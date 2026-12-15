"""

Score: combine one brand's matches into a Result (score + flag/review/ignore).

score = strongest match + small bonus when two detectors agree;

flag >= 0.8, review 0.5-0.8, ignore < 0.5

An allowlist match means outcome "ignore" regardless of other matches.

"""

from .types import Match, Result

FLAG_AT = 0.8
REVIEW_AT = 0.5

# raises score when more than one detector independently catches the same brand on the same host
BONUS = 0.1

def score(brand: str, matches: list[Match]) -> Result:
    # allowlist wins over everything
    if any(m.detector == "allowlist" for m in matches):
        return Result(brand, 0.0, "ignore", matches)

    best = max(m.strength for m in matches)
    detectors = {m.detector for m in matches}
    if len(detectors) > 1: # two or more different detectors
        best = min(1.0, round(best + BONUS, 2))

    if best >= FLAG_AT:
        outcome = "flag"
    elif best >= REVIEW_AT:
        outcome = "review"
    else:
        outcome = "ignore"
    return Result(brand, best, outcome, matches)