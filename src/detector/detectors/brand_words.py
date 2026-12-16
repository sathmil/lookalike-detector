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

def _peel(token: str, brands: dict) -> list[str]:
    # peel off brand tokens from the start of a token, return the rest
    for name in brands:
        if token.startswith(name) and len(token) > len(name):
            return [name] + segment(token[len(name):])
        i = token.find(name)
        if i > 0 and token[:i]in PHISHY:
            after = token[i + len(name):]
            return [token[:i], name] + (segment(after) if after else [])
    return None

def split_words(label: str, brands: dict) -> list[str]:
    # split label on "-", keep exact brand tokens, segment the rest
    result = []
    for token in label.split("-"):
        if token in brands:
            result.append(token)
        elif (peeled := _peel(token, brands)) is not None:
            result.extend(peeled)
        else:
            result.extend(segment(token))
    return result

def detect(n: Normalized, brands: dict) -> list[Match]:
    # fast exit: every rule below needs at least one brand in the registrable label
    if not any(name in n.registrable_label for name in brands):
        return []
    label = n.registrable_label
    words = split_words(label, brands)
    result = []

    for name in brands:
        others = [w for w in words if w != name]
        if label == name:
            if n.private_suffix:
                result.append(Match(name, "brand_words", 0.9, f"label is exactly '{name}' on hosting platform '{n.suffix}'"))
            else: 
                result.append(Match(name, "brand_words", 0.6, f"label is exactly '{name}' on another suffix ('{n.suffix}')"))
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