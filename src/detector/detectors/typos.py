"""
Typos: catch misspelled brands (paypa1, googel, aple) by OSA edit distance, relative to brand length.

Strips phishy words first, so paypasecure → paypa still matches. Exact brand (distance 0) is left to brand_words.
Known false positives, accepted for now: real words near a brand (apply, goggle).

"""
from rapidfuzz.distance import OSA
from .brand_words import PHISHY
from ..types import Match, Normalized

STRONG = 0.2
WEAK = 0.34
MIN_LEN = 5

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
    result = []
    for name in brands:
        best = None
        if len(name) < MIN_LEN:
            continue
        for text, had_phishy in _candidates(n.registrable_label):
            dist = OSA.distance(name, text)
            if dist == 0:
                continue # exact brand, it's brand_words' job
            ratio = dist / len(name)
            if ratio <= STRONG:
                strength = 0.9
            elif ratio <= WEAK:
                strength = 0.6
            else: 
                continue # too weak to be a typo
            if had_phishy:
                strength = 0.9
            best = max(best, strength) if best is not None else strength
        if best is None:
            continue
        result.append(Match(name, "typos", best, f"'{text}' is {dist} edit(s) from '{name}'"))
    return result