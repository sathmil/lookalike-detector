"""M2 — YOURS TO WRITE. See spec: Detectors > allowlist."""

from ..types import Match, Normalized


def detect(n: Normalized, brands: dict) -> list[Match]:
    result = []
    registrable = n.registrable_label + "." + n.suffix
    for name, info in brands.items():
        if registrable in info["official"]:
            result.append(Match(name, "allowlist", 1.0, f"{registrable} is an official {name} domain"))
    return result