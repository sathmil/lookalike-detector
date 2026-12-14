"""M1 — YOURS TO WRITE.

Turn a raw hostname into a Normalized record, or return None for junk.
Order matters (see spec): trim -> lowercase -> strip "*." -> IDNA decode -> public suffix split
-> labels and hyphen tokens -> confusable skeleton (M3).

Tests: tests/normalize_cases.json  (run: pytest -k normalize)
"""

from .types import Normalized


def normalize(raw: str) -> Normalized | None:
    raise NotImplementedError("M1: write normalize()")
