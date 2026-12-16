"""Shared data types. These are the interfaces from the spec; change them if your design changes."""

from dataclasses import dataclass, field
from typing import Literal

Outcome = Literal["flag", "review", "ignore"]


@dataclass
class Normalized:
    original: str                 # exactly as received
    unicode: str                  # host after lowercasing, stripping "*." and IDNA decoding
    registrable_label: str        # label just left of the public suffix, e.g. "paypal-help"
    suffix: str                   # public suffix, e.g. "co.uk"
    subdomains: list[str] = field(default_factory=list)   # labels left of the registrable label
    tokens: list[str] = field(default_factory=list)       # hyphen-split pieces of the registrable label
    had_punycode: bool = False
    wildcard: bool = False
    private_suffix: bool = False  # suffix is a hosting platform (vercel.app, github.io): anyone can register under it

@dataclass
class Match:
    brand: str
    detector: str                 # "allowlist" | "brand_words" | "subdomain" | "typos" | "unicode"
    strength: float               # 0 to 1
    evidence: str                 # human-readable reason, shown in the extension popup


@dataclass
class Result:
    brand: str
    score: float
    outcome: Outcome
    matches: list[Match] = field(default_factory=list)
