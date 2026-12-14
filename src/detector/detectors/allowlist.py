"""

Allowlist: match a brand when the host's registrable domain is one of its official domains.

Exact comparison on the decoded domain, so login.paypal.com matches paypal.com but a homograph
like аpple.com (Cyrillic а) does not. Never compare skeletons here. score() turns any allowlist
match into "ignore".

"""
from ..types import Match, Normalized


def detect(n: Normalized, brands: dict) -> list[Match]:
    result = []
    registrable = n.registrable_label + "." + n.suffix
    for name, info in brands.items():
        if registrable in info["official"]:
            result.append(Match(name, "allowlist", 1.0, f"{registrable} is an official {name} domain"))
    return result