"""

Turn a raw hostname into a Normalized record, or return None for junk.
Order: trim -> lowercase -> strip "*." -> IDNA decode -> public suffix split
-> labels and hyphen tokens -> confusable skeleton (M3).

Tests: tests/normalize_cases.json  (run: pytest -k normalize)

"""
import idna
import tldextract
from .types import Normalized

# Private suffixes count (vercel.app, github.io): whoever registers under them controls the name
_extract = tldextract.TLDExtract(include_psl_private_domains=True)

def _decode_label(label: str) -> str:
    # Decode a single label from Punycode if it starts with "xn--", else return as-is.
    if not label.startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except UnicodeError:
        return None
    
def normalize(raw: str) -> Normalized | None:
    s = raw.strip().lower()
    # if empty after trimming, return None
    wildcard = s.startswith("*.")
    if wildcard:
        s = s[2:]
    if not s:
        return None
    labels = s.split(".")
    had_punycode = any(label.startswith("xn--") for label in labels)
    try:
        host = idna.decode(s)
    except UnicodeError:
        decoded = [_decode_label(label) for label in labels]
        if None in decoded: # not even valid punycode: junk
            return None
        host = ".".join(decoded)

    ext = _extract(host)
    if not ext.domain or not ext.suffix:
        return None

    return Normalized(
        original = raw,
        unicode = host,
        registrable_label = ext.domain,
        suffix = ext.suffix,
        subdomains = ext.subdomain.split(".") if ext.subdomain else [],
        tokens = ext.domain.split("-") if ext.domain else [],
        had_punycode = had_punycode,
        wildcard = wildcard,
        private_suffix = ext.is_private
    )
