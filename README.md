# Lookalike Domain Detector
> Finds phishing domains that imitate real brands, as soon as their security certificates are issued.

**19.8M** hostnames checked in 1 hour · **24×** faster after profiling · **5** detectors · **62** tests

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
* **Precision: in progress.** A random sample of 200 flags is being checked by hand, using rules
  written down *before* looking at the data ([docs/LABELING.md](docs/LABELING.md)).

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

## Next steps

- [ ] Measure precision from the hand-checked sample
- [ ] Fix the biggest sources of false alarms, run again, compare
- [ ] Detect lookalike letters inside subdomains

## Known limitations

* `typos` can flag ordinary words close to short brand names (`case` is one letter from `chase`).
* "Unique" means not seen in the last 5–10 minutes, not unique across all time.

## Credits

Brand list from Check Point Research's
[Q2 2026 Brand Phishing Report](https://blog.checkpoint.com/research/which-brands-are-impersonated-most-inside-the-q2-2026-brand-phishing-report/).
Live stream by [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go).

## License

MIT. See [LICENSE](LICENSE).
