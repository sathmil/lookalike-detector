"""
Subdomain detector: catches a brand name placed in front of someone else's domain.

Attackers own account-verify.xyz, so they can put anything to its left, e.g.
paypal.com.account-verify.xyz. A user skimming the start of the URL reads "paypal.com".

How it decides, per brand:
  0.9  the brand's real domain is spelled out in the subdomains  (paypal.com.account-verify.xyz)
  0.9  the brand is a subdomain word and the host has a phishy word  (login.paypal.evil.com)
  0.6  the brand is a subdomain word, nothing else suspicious  (paypal.my-blog.net)

Returns nothing when the host is on any brand's official domain (paypal.google.com: Google controls it). 
The real-domain check is a substring test, so mypaypal.com.evil.xyz also scores 0.9.

"""

from ..types import Match, Normalized
from ..detectors.brand_words import split_words, PHISHY
    
def detect(n: Normalized, brands: dict) -> list[Match]:
    if not n.subdomains:
        return []
    registrable = n.registrable_label + "." + n.suffix
    for info in brands.values():
        if registrable in info["official"]:
            return []
    joined = ".".join(n.subdomains)
    # fast exit before any segmenting: every rule needs a brand name or an official domain in the subdomains
    if not any(name in joined or any(d in joined for d in info["official"]) for name, info in brands.items()):
        return []
    sub_words = []
    for domain in n.subdomains:
        sub_words.extend(split_words(domain, brands))
    all_words = sub_words + split_words(n.registrable_label, brands)
    
    result = []
    for name, info in brands.items():
        hit = next((d for d in info["official"] if d in joined), None)
        if hit:
            result.append(Match(name, "subdomain", 0.9, f"subdomain contains '{hit}'"))
        elif name in sub_words and any(word in PHISHY for word in all_words):
            result.append(Match(name, "subdomain", 0.9, "subdomain contains brand and phishy word"))
        elif name in sub_words:
            result.append(Match(name, "subdomain", 0.6, f"subdomain contains '{name}'"))
    return result
