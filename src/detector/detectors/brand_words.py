"""

Brand + words: find a brand inside the registrable label (combosquatting).

Splits the label on hyphens, then segments each non-brand piece with wordsegment. Strengths:
  0.9  label is exactly the brand (google.net) or brand + a PHISHY word (paypal-login)
  0.6  brand + other words (applebank), or label starts with the brand (appleinsider)
  none brand only inside another word (pineapple)
Two or more brands in one label caps every match at 0.6 (googleapple).

"""

from wordsegment import load, segment
from ..types import Match, Normalized

load()  # load the wordsegment model

PHISHY = {"login", "secure", "account", "support", "help"}

def split_words(label: str, brands: dict) -> list[str]:
    # split label on "-", keep exact brand tokens, segment the rest
    result = []
    for token in label.split("-"):
        if token in brands:
            result.append(token)
        else:
            result.extend(segment(token))
    return result

def detect(n: Normalized, brands: dict) -> list[Match]:
    label = n.registrable_label
    words = split_words(label, brands)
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