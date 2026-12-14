"""M2 — YOURS TO WRITE. See spec: Detectors > brand_words."""

from wordsegment import load, segment
from ..types import Match, Normalized

load()  # load the wordsegment model

PHISHY = {"login", "secure", "account", "support", "help"}

def _words(n: Normalized, brands: dict) -> list[str]:
    # helper: label -> words list
    result = []
    for token in n.tokens:
        if token in brands: 
            result.append(token)
        else:
            result.extend(segment(token))
    return result

def detect(n: Normalized, brands: dict) -> list[Match]:
    label = n.registrable_label
    words = _words(n, brands)
    result = []

    for name in brands:
        others = [w for w in words if w != name]
        if label == name:
            result.append(Match(name, "brand_words", 0.9, f"label is exactly '{name}'"))
        elif name in words:
            phishy = [w for w in others if w in PHISHY]
            if phishy:
                result.append(Match(name, "brand_words", 0.9, f"'{name}' + phishy word '{phishy[0]}'"))
            else:
                result.append(Match(name, "brand_words", 0.6, f"'{name}' + other words {others}"))
        elif label.startswith(name):
            result.append(Match(name, "brand_words", 0.6, f"label starts with '{name}'"))
    
    if len(result) > 1:
        for m in result:
             m.strength = min(0.6, m.strength)  # multiple brands: cap strength at 0.6
    return result