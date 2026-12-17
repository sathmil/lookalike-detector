# Lookalike Domain Detector
> Finds phishing domains that imitate real brands, as soon as their security certificates are issued.

**19.8M** hostnames checked in 1 hour · **24×** faster after profiling · **5** detectors · **70** tests

`Python` · `asyncio` · `SQLite` · `Docker` · `Certificate Transparency` · `DNS`

## What it does

Phishing sites need HTTPS to look trustworthy, so they get a TLS certificate, and every trusted
certificate is published to public **Certificate Transparency (CT) logs**, often before the site is
used in an attack. This tool reads that live stream (about 5,000 hostnames a second) and flags
domains built to imitate well-known brands.

| Hostname | Result | Why |
|---|---|---|
| `paypal-secure-login.com` | flag | brand + phishy words |
| `paypal.com.account-verify.xyz` | flag | real domain placed in front of an attacker's domain |
| `аpple.com` | flag | Cyrillic "а" that looks like a Latin "a" |
| `paypal.my-blog.net` | review | brand in a subdomain, nothing else suspicious |
| `paypal.com` | ignore | the brand's own domain |

Every alert comes with a plain-English reason, so a person can check it.

## How it works

```mermaid
flowchart LR
    A[CT log stream] --> B[Remove repeats]
    B --> C[Normalize]
    C --> D[5 detectors]
    D --> E[Score]
    E --> F[(SQLite)]
```

Each hostname is cleaned up (Unicode decoded, split into name and suffix like `.co.uk`), then checked
by five detectors:

| Detector | Catches |
|---|---|
| `allowlist` | the brand's own domains, so they're never flagged |
| `brand_words` | brand plus other words: `paypal-secure-login.com` |
| `subdomain` | brand in front of someone else's domain: `paypal.com.evil.xyz` |
| `typos` | small misspellings: `paypa1.com` |
| `unicode` | lookalike letters from other alphabets: `аpple.com` |

The score is the strongest match, with a bonus when two detectors agree. A score of 0.8 or more is a
flag; 0.5 or more goes to review.

## Results

From a 1-hour run on the live stream:

* Processed **19.8 million** certificate hostnames (3.2 million unique) at 5,500 per second, with
  zero dropped connections. 982 flagged, 18,576 sent to review.
* **24× faster detection.** Profiling showed one step (splitting names into words) took 90% of the
  time. Skipping it when no brand name is present raised throughput from 595 to 14,285 hostnames per
  second, with identical results.
* **93% of early alerts were the brands' own servers**, such as Amazon's `amazonaws.com`. Verifying
  and allowlisting those domains removed them.
* **Baseline precision: 10.5–12.7%** (95% CI 7–19%) on a blind random sample of 200 flags, labeled
  with rules written down *before* looking at the data ([docs/LABELING.md](docs/LABELING.md)).
  Every false alarm was traced to a cause:
  * **30%** were unregistered `.ph` names. The `.ph` registry answers for every name, so a parking
    server gets certificates for names nobody registered.
  * **25%** were real words and products one letter from a brand (`openam` → openai,
    `ample` → apple, `case` → chase).
  * **6%** were corporate security proxies that add their own domain to real URLs (`.mcas.ms`).

## A few key decisions

* **Explainable rules, not a black-box model.** Every alert states its reason, which makes it
  possible to check results and measure precision honestly.
* **Profile before optimizing.** The slow part wasn't where I expected it to be.
* **Remove repeats with two rotating sets.** The same certificate appears in several logs within
  minutes. Two sets give a rolling 5–10 minute memory without unbounded growth.
* **Save in batches every 5 seconds.** Fast, and a crash loses at most 5 seconds of results.
* **Measure before tuning.** Precision is recorded before any fixes, so improvements are a real
  before-and-after comparison.

## How to run it

```shell
git clone https://github.com/sathmil/lookalike-detector.git
cd lookalike-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src pytest
```

Check one hostname:

```shell
PYTHONPATH=src python -c "from detector.pipeline import detect; print(detect('paypal-secure-login.com'))"
```

Running on the live stream needs Docker. Setup and all options are in [docs/USAGE.md](docs/USAGE.md).

## Tests

```shell
PYTHONPATH=src pytest
```

Runs all 86 tests in under a second, with no network needed.

Detection cases are plain data in `tests/cases.json`: hostname, brand, expected outcome, and the
detector expected to fire. Each case is tagged with the milestone that added it, so you can run one
group at a time:

```shell
PYTHONPATH=src pytest -k normalize   # M1: normalize() (Unicode decoding, public suffix split)
PYTHONPATH=src pytest -k M1          # M1: junk input handled end to end
PYTHONPATH=src pytest -k M2          # M2: allowlist, brand + words, subdomain, scoring
PYTHONPATH=src pytest -k M3          # M3: typos, Unicode lookalikes
PYTHONPATH=src pytest -k M4          # M4: fixes from the brand list review (private suffixes, short brands, brand + phishy word)
PYTHONPATH=src pytest -k M5          # M5: live data (brand-owned infrastructure, fast-exit edge cases)
PYTHONPATH=src pytest -k M6          # M6: precision fixes from run 2 labels (typo alone is review, security proxies skipped)
```

Or by file:

| File | Tests |
|---|---|
| `tests/test_normalize.py` | hostname cleanup: Unicode/punycode decoding, wildcards, public suffixes, junk |
| `tests/test_cases.py` | every detection case in `tests/cases.json`, end to end through `detect()` |
| `tests/test_ingest.py` | live ingest without a network: message parsing, the dedupe window, batched writes, per-minute counters, and what each reported number means |
| `tests/test_store.py` | the database creates every table |
| `tests/test_analyze.py` | the statistics behind precision: Wilson intervals and the uncertain-row range |
| `tests/test_dnscheck.py` | check if each stored hostname's domain is actually registered |

```shell
PYTHONPATH=src pytest tests/test_ingest.py -v
```

## Next steps

- [x] Measure baseline precision from the hand-checked sample
- [x] Fix 1: a typo alone goes to review, not flag
- [x] Fix 2a: skip security proxy suffixes
- [x] Fix 2b: allowlist verified brand infrastructure (half of the review queue was Microsoft and JPMorgan internal domains)
- [x] Fix 3: DNS check drops unregistered wildcard names (caught 63 of 64 hand-labeled ones, none wrongly)
- [ ] New 1-hour run and new labeled sample to measure precision after the fixes
- [ ] Detect lookalike letters inside subdomains

## Known limitations

* A typo of a brand alone (`googel.com`) goes to review, not flag, unless it comes with a phishy word
  or lookalike digits (`paypa1.com`). This trades a little recall for far fewer false alarms.
* "Unique" means not seen in the last 5–10 minutes, not unique across all time.

## Credits

Brand list from Check Point Research's
[Q2 2026 Brand Phishing Report](https://blog.checkpoint.com/research/which-brands-are-impersonated-most-inside-the-q2-2026-brand-phishing-report/).
Live stream by [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go).

## License

MIT. See [LICENSE](LICENSE).