"""
Apply the mechanical labeling rules from docs/LABELING.md to a sample CSV.

Run:  PYTHONPATH=src python scripts/autolabel.py labels/run2_flag.csv
      PYTHONPATH=src python scripts/autolabel.py labels/run2_review.csv --rows 50

Decides (fills label + rule):   N1 not registered, L1 brand owns it, M1 VirusTotal >= 2 engines
Suggests (notes only):          I1-I3 name tests; plus the DNS/whois/VT facts it found
Never decides:                  L2 (a real unrelated business/product/word): that's your judgment

Never overwrites a row that already has a label, so it's safe to rerun.
Network answers are cached in data/autolabel_cache.json, so reruns cost no API quota.
VirusTotal needs a free API key in the environment:  export VT_API_KEY="..."
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import tldextract
from rapidfuzz.distance import OSA

from detector.pipeline import load_brands

EXTRACT = tldextract.TLDExtract(include_psl_private_domains=True)
CACHE_FILE = Path("data/autolabel_cache.json")
VT_PAUSE = 15.5          # free VirusTotal tier: 4 lookups per minute
# I1 action words, copied from docs/LABELING.md
ACTION = ("login", "verify", "secure", "account", "support", "help", "billing",
          "auth", "update", "wallet", "recovery")
# whois registrant names that mean "the brand owns it", when they differ from the brand name
OWNER_NAMES = {"facebook": ["meta platforms"], "instagram": ["meta platforms", "instagram"],
               "whatsapp": ["meta platforms", "whatsapp"], "chatgpt": ["openai"],
               "linkedin": ["linkedin", "microsoft"], "chase": ["jpmorgan"]}


# ---------- cache: remember every network answer ----------

def load_cache() -> dict:
    return json.loads(CACHE_FILE.read_text()) if CACHE_FILE.exists() else {}


def save_cache(cache: dict) -> None:
    CACHE_FILE.parent.mkdir(exist_ok=True)
    CACHE_FILE.write_text(json.dumps(cache, indent=1))


def cached(cache: dict, key: str, fetch):
    """Return cache[key], calling fetch() only the first time."""
    if key not in cache:
        cache[key] = fetch()
        save_cache(cache)        # save after every answer: an interrupted run loses nothing
    return cache[key]


# ---------- lookups ----------

def dig(kind: str, name: str) -> list[str] | None:
    """DNS answers for one record type. None means the lookup itself failed (timeout)."""
    r = subprocess.run(["dig", "+short", "+time=3", "+tries=2", kind, name],
                       capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        return None
    return sorted(line for line in r.stdout.split() if line)


def whois_org(domain: str) -> str | None:
    """Registrant organization from whois, if the registry shows one."""
    try:
        r = subprocess.run(["whois", domain], capture_output=True, text=True,
                           errors="replace", timeout=30)
    except subprocess.TimeoutExpired:
        return None              # some whois servers never answer: treat as "no registrant shown"
    # [ \t]* not \s*: an empty field must not swallow the newline and grab the next line
    m = re.search(r"Registrant Organi[sz]ation:[ \t]*([^\r\n]*)", r.stdout, re.IGNORECASE)
    org = m.group(1).strip() if m else ""
    # privacy services hide the real owner: that's no answer, not an owner
    if not org or any(w in org.lower() for w in ("redacted", "privacy", "masking", "withheld")):
        return None
    return org


def virustotal(domain: str) -> dict | None:
    """last_analysis_stats for a domain, {} if VirusTotal has never seen it, None if no key."""
    key = os.environ.get("VT_API_KEY")
    if not key:
        return None
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/domains/{domain}",
                                 headers={"x-apikey": key})
    time.sleep(VT_PAUSE)     # stay under the free-tier rate limit
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)["data"]["attributes"]["last_analysis_stats"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {}
        raise


# ---------- name tests (I1-I3), suggestions only ----------

def brand_in_name(brand: str, name: str) -> bool:
    """Brand appears in the name, exactly or (brands of 5+ letters) one edit away."""
    if brand in name:
        return True
    if len(brand) < 5:
        return False
    for token in re.split(r"[^a-z0-9]+", name):
        for size in (len(brand) - 1, len(brand), len(brand) + 1):
            for i in range(len(token) - size + 1):
                if OSA.distance(token[i:i + size], brand) <= 1:
                    return True
    return False


def name_suggestion(host: str, brand: str, official: list[str]) -> str | None:
    ext = EXTRACT(host)
    name = host[: -len(ext.suffix) - 1] if ext.suffix else host   # everything left of the suffix
    if ext.subdomain and any(d in ext.subdomain for d in official):
        return "I2 (official domain inside someone else's)"
    if "xn--" in host:
        return "I3? (punycode: check for homograph)"
    if brand_in_name(brand, name):
        words = [w for w in ACTION if w in name]
        if words:
            return f"I1 ({brand} + {', '.join(words)})"
    return None


# ---------- one row ----------

def label_row(row: dict, brands: dict, cache: dict) -> None:
    host = row["hostname"]
    ext = EXTRACT(host)
    reg = ext.top_domain_under_public_suffix           # registrable domain, e.g. x.chatgpt.site
    row_brands = row["brands"].split()
    facts = []

    # N1: not registered. Skip hosting platforms: their customer names never have NS records.
    if not ext.is_private:
        ns = cached(cache, f"ns:{reg}", lambda: dig("NS", reg))
        if ns == []:
            a = cached(cache, f"a:{reg}", lambda: dig("A", reg))
            probe = f"zz-unregistered-probe-7731.{ext.suffix}"   # an invented name
            a_probe = cached(cache, f"a:{probe}", lambda: dig("A", probe))
            if a and a == a_probe:
                row.update(label="parked", rule="N1",
                           notes=f"AUTO: no NS; resolves like invented {probe} ({', '.join(a)})")
                return
            if a == []:
                facts.append("GONE: NXDOMAIN now, but it existed when the certificate was issued "
                             "(expired, deleted or taken down?): check crt.sh and VT history")
            else:
                facts.append(f"no NS but A={a} differs from invented name")
        elif ns is None:
            facts.append("NS lookup timed out")
        else:
            facts.append(f"NS {ns[0]}")

    # L1: the brand owns it (whois registrant). Hosting platforms: registrant is the platform.
    if not ext.is_private:
        org = cached(cache, f"whois:{reg}", lambda: whois_org(reg))
        if org:
            facts.append(f"registrant {org}")
            for b in row_brands:
                if any(n in org.lower() for n in [b] + OWNER_NAMES.get(b, [])):
                    row.update(label="legitimate", rule="L1",
                               evidence_url=f"https://lookup.icann.org/en/lookup?name={reg}",
                               notes=f"AUTO: whois registrant '{org}'")
                    return

    # M1: VirusTotal, 2+ engines say malicious
    stats = cached(cache, f"vt:{reg}", lambda: virustotal(reg)) if os.environ.get("VT_API_KEY") \
        else cache.get(f"vt:{reg}")
    if stats is None:
        facts.append("VT not checked")
    elif stats == {}:
        facts.append("VT: never seen")
    else:
        facts.append(f"VT malicious={stats.get('malicious', 0)} suspicious={stats.get('suspicious', 0)}")
        if stats.get("malicious", 0) >= 2:
            row.update(label="malicious", rule="M1",
                       evidence_url=f"https://www.virustotal.com/gui/domain/{reg}",
                       notes=f"AUTO: VT {stats['malicious']} engines malicious. CHECK L2 first. " + "; ".join(facts))
            return

    # Not decided: leave label empty, give the person a suggestion and the facts
    for b in row_brands:
        s = name_suggestion(host, b, brands.get(b, {}).get("official", []))
        if s:
            facts.insert(0, f"SUGGEST {s}; check L2 first")
            break
    if ext.is_private:
        facts.insert(0, f"hosting platform {ext.suffix}")
    row["notes"] = "TODO: " + "; ".join(facts)


# ---------- main ----------

def main() -> None:
    p = argparse.ArgumentParser(description="Apply mechanical labeling rules to a sample CSV.")
    p.add_argument("csv", type=Path, help="e.g. labels/run2_flag.csv")
    p.add_argument("--rows", type=int, default=None, help="only the first N rows (e.g. 50 reviews)")
    args = p.parse_args()

    with args.csv.open(newline="") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        rows = list(reader)
    brands = load_brands()
    cache = load_cache()
    if not os.environ.get("VT_API_KEY"):
        print("VT_API_KEY not set: skipping VirusTotal (M1)", file=sys.stderr)

    todo = rows[: args.rows] if args.rows else rows
    for i, row in enumerate(todo, 1):
        if row["label"]:                 # already labeled (by you or an earlier run): never touch
            continue
        label_row(row, brands, cache)
        print(f"{i:3}/{len(todo)} {row['label'] or '-':11} {row['rule'] or '':3} {row['hostname']}",
              file=sys.stderr)

    # write to a temp file, then swap it in: a crash mid-write can't corrupt your labels
    tmp = args.csv.with_suffix(".tmp")
    with tmp.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    tmp.replace(args.csv)

    decided = sum(1 for r in todo if r["label"])
    print(f"{decided}/{len(todo)} rows labeled; {len(todo) - decided} left for you (notes start with TODO)")


if __name__ == "__main__":
    main()
