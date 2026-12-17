"""Glue (assisted boilerplate): runs normalize -> detectors -> score for one hostname.

No detection logic lives here. If you change the order of steps, that is a design
decision: make it yourself and note it in the README.
"""

import json
from pathlib import Path

from . import normalize as _normalize
from . import score as _score
from .detectors import allowlist, brand_words, subdomain, typos, unicode_
from .types import Match, Result

CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"
BRANDS_FILE = CONFIG_DIR / "brands.json"
PROXIES_FILE = CONFIG_DIR / "proxies.json"
DETECTORS = [allowlist, brand_words, subdomain, typos, unicode_]


def load_brands(path: Path = BRANDS_FILE) -> dict:
    return json.loads(path.read_text())["brands"]

def load_proxies(path: Path = PROXIES_FILE) -> frozenset[str]:
    return frozenset(json.loads(path.read_text())["suffixes"])

PROXIES = load_proxies()   # read once at import; checked for every hostname

def detect(raw: str, brands: dict | None = None) -> dict[str, Result] | None:
    """Return {brand: Result} for every brand with at least one match, or None for junk input."""
    brands = brands if brands is not None else load_brands()
    n = _normalize.normalize(raw)
    if n is None:
        return None
    # Security proxy: a real URL rewritten by a CASB (outlook.com.mcas.ms). Not junk, just no matches.
    if f"{n.registrable_label}.{n.suffix}" in PROXIES:
        return {}
    by_brand: dict[str, list[Match]] = {}
    for d in DETECTORS:
        for m in d.detect(n, brands):
            by_brand.setdefault(m.brand, []).append(m)

    return {brand: _score.score(brand, ms) for brand, ms in by_brand.items()}
