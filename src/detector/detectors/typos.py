"""
Typos: catch misspelled brands (paypa1, googel, aple) by OSA edit distance, relative to brand length.

Flags only when the typo comes with a phishy word (paypasecure, counbase-log-in) or lookalike
digits (paypa1, g00gle). A typo alone is a review: run 2's labels showed most typo-only flags
were real words or products one edit from a brand (openam/openai, ample/apple, case/chase).
"""

from rapidfuzz.distance import OSA
from .brand_words import PHISHY
from ..types import Match, Normalized

WEAK = 0.34     # max edits as a share of brand length (1 edit for 5-letter brands, 2 for 6+)
MIN_LEN = 5     # shorter brands (dhl, usps) match too many real words
# digits that stand in for letters; real words and product names never do this
DIGIT_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})


def _candidates(label: str) -> list[tuple[str, bool]]:
    # pieces of the label that might be a misspelled brand, bool true when there was a phishy word
    base = [label] + label.split("-")
    candidates = [(text, False) for text in base]
    for text in base:
        for p in PHISHY:
            if text.startswith(p) and len(text) > len(p):
                candidates.append((text[len(p):], True))
            if text.endswith(p) and len(text) > len(p):
                candidates.append((text[:-len(p)], True))
    return candidates


def detect(n: Normalized, brands: dict) -> list[Match]:
    label = n.registrable_label
    # a phishy word anywhere in the label, hyphens ignored, so "counbase-log-in" counts as login
    phishy_anywhere = any(p in label.replace("-", "") for p in PHISHY)
    result = []
    for name in brands:
        if len(name) < MIN_LEN:
            continue
        best = None                                  # (strength, text, dist) of the best candidate
        for text, had_phishy in _candidates(label):
            dist = OSA.distance(name, text)
            if dist == 0:
                continue                             # exact brand: brand_words' job
            if dist / len(name) > WEAK:
                continue                             # too far to be a typo
            # A small edit alone is common in real words and products (openam/openai,
            # ample/apple, case/chase): baseline labels showed most such flags were false.
            # So it's a review, unless a phishy word or lookalike digits make it deliberate.
            strength = 0.9 if (had_phishy or phishy_anywhere) else 0.6
            if text.translate(DIGIT_LOOKALIKES) == name:
                strength = 0.9                       # paypa1, g00gle: deliberate imitation
            if best is None or strength > best[0]:
                best = (strength, text, dist)
        if best:
            strength, text, dist = best
            result.append(Match(name, "typos", strength, f"'{text}' is {dist} edit(s) from '{name}'"))
    return result