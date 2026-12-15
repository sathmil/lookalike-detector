"""
Unicode: catch homographs (pаypal with a Cyrillic а) by mapping lookalike characters to Latin.

Only runs when the registrable label has a non-ASCII character. Skeleton = each character's first
ASCII lookalike; compared to the brand with OSA distance (0 → 0.9, 1 → 0.7, brand + phishy word → 0.9).
Mixing scripts (Latin + Cyrillic) adds 0.1. Never use the skeleton for allowlisting.
Known gap: only checks the registrable label, so a homograph in a subdomain (pаypal.evil.com) is missed.
"""
from functools import lru_cache
from confusable_homoglyphs import confusables
from rapidfuzz.distance import OSA
from .brand_words import split_words, PHISHY
from ..types import Match, Normalized

# to remember answers because the confusables lookup is slow
@lru_cache(maxsize=None)
def _twin(c: str) -> str:
    if c.isascii():
        return c
    found = confusables.is_confusable(c, preferred_aliases=["latin"], greedy=True)
    if found:
        for homoglyph in found[0]['homoglyphs']:
            if homoglyph['c'].isascii():
                return homoglyph['c']
    return c

def _skeleton(s: str) -> str:
    return ''.join(_twin(c) for c in s)


def detect(n: Normalized, brands: dict) -> list[Match]:
    label = n.registrable_label
    if label.isascii():
        return []
    skeleton = _skeleton(label)
    words = split_words(skeleton, brands)
    mixed = confusables.is_mixed_script(label)
    result = []
    for name in brands:
        d = OSA.distance(name, skeleton)
        if d == 0:
            strength = 0.9
        elif name in words and any(p in words for p in PHISHY):
            strength = 0.9
        elif d == 1:
            strength = 0.7
        else:
            continue
        if mixed:
            strength = min(1.0, round(strength + 0.1, 2))
        result.append(Match(name, "unicode", strength, f"'{label}' → '{skeleton}'"))
    return result