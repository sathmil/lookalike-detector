# Lookalike Domain Detector
> Finds phishing lookalike domains in live Certificate Transparency logs, as certificates are issued.

**19.8M** certificate hostnames processed in 1 hour · **24×** faster after profiling · **5** explainable detectors · **62** tests

`Python` · `asyncio` · `SQLite` · `Docker` · `Certificate Transparency` · `DNS / IDNA` · `profiling` · `experimental design`

---

## What it does

Phishing sites need HTTPS to look real, so they get TLS certificates, and every trusted certificate is
published to public **Certificate Transparency logs**, often before the site is used in an attack.
This tool reads that live stream (~5,000 hostnames per second) and flags domains built to imitate
well-known brands:

| Hostname | Verdict | Why |
|---|---|---|
| `paypal-secure-login.com` | 🚩 flag | brand + phishy words |
| `paypal.com.account-verify.xyz` | 🚩 flag | real domain placed in front of an attacker's domain |
| `аpple.com` (Cyrillic "а") | 🚩 flag | Unicode homograph |
| `paypal.my-blog.net` | ⚠️ review | brand in a subdomain, nothing else suspicious |
| `paypal.com` | ✅ ignore | the brand's own domain |

Every alert carries human-readable evidence, so a person can check why it fired.

## How it works

```mermaid
flowchart LR
    A[CT log stream<br/>~5k hostnames/s] --> B[Parse +<br/>dedupe window]
    B --> C[Normalize<br/>IDNA, public suffix]
    C --> D[5 detectors]
    D --> E[Score<br/>flag / review / ignore]
    E --> F[(SQLite)]
    F --> G[Blind labeling<br/>→ precision]
```

| Detector | Catches |
|---|---|
| `allowlist` | the brand's own domains, so they're never flagged |
| `brand_words` | brand plus words: `paypal-secure-login.com` |
| `subdomain` | brand in front of someone else's domain: `paypal.com.evil.xyz` |
| `typos` | one or two edits from the brand: `paypa1.com` |
| `unicode` | lookalike characters from other alphabets: `аpple.com` |

Score = strongest match, plus a bonus when two detectors agree. ≥ 0.8 is a flag, ≥ 0.5 a review.

## Results

**1-hour baseline run** against the live CT stream:

| | |
|---|---|
| Certificate hostnames processed | **19.8M** (5,504/s, zero disconnects) |
| Unique hostnames | **3.2M** |
| Flagged / sent to review | **982 / 18,576** |

**Findings so far**
* **Profiling paid off: 24× throughput.** Word segmentation took ~90% of runtime. A cheap substring
  check before it raised throughput from 595 to 14,285 hostnames/s, with identical results on 20k real hostnames.
* **93% of early alerts were brands' own infrastructure.** Domains like `amazonaws.com` aren't on
  any "official domains" list, so the detector flagged Amazon's own cloud. Verifying and allowlisting them fixed it.
* **Precision: in progress.** Measured on a blind random sample of 200 flags, using labeling rules
  fixed *before* looking at the data ([`docs/LABELING.md`](docs/LABELING.md)).

## Engineering decisions

* **Explainable rules instead of a black-box model.** Every alert states its evidence. That's what
  makes it possible to label results and measure precision honestly.
* **Profile before optimizing.** The bottleneck wasn't where I expected: one library call was 90% of the time.
* **Two rotating sets for deduplication.** The same certificate shows up in several logs within
  minutes. Two generations give a sliding window with bounded memory and no reset gap.
* **Store per-minute deltas, not running totals.** Totals are a `SUM()`, and a crash never leaves a wrong number.
* **Batch writes every 5 seconds.** One transaction instead of thousands; a crash loses at most 5 seconds.
* **Measure before tuning.** Baseline precision is recorded before any fixes, so improvements are a real before/after comparison.
* **Pre-registered, blind labeling.** Rules and the random sample were committed before labeling,
  and the sample hides scores, so the result can't be nudged toward a better number.

## Run it

```shell
git clone https://github.com/sathmil/lookalike-detector.git
cd lookalike-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src pytest                                   # 62 tests, no network
PYTHONPATH=src python -c "from detector.pipeline import detect; print(detect('paypal-secure-login.com'))"
```

Watching the live stream needs Docker. Setup, every script's options and database queries are in
[`docs/USAGE.md`](docs/USAGE.md).

## Roadmap

- [x] Five detectors with a scored, explainable output
- [x] Live CT ingest with dedupe, batching and per-minute stats
- [x] 1-hour baseline run
- [ ] Precision from the blind labeled sample
- [ ] Fix the two largest false-positive sources, rerun, compare precision before and after
- [ ] Homograph detection in subdomains

## Known limitations

* `typos` catches ordinary words one edit from short brands (`case` → chase). Measured in the
  baseline; next on the fix list.
* "Unique" means unique within a 5–10 minute window, not all time.
* Never open flagged domains directly. Use passive lookups (whois, DNS, VirusTotal).

## Credits

Brand list from Check Point Research's
[Q2 2026 Brand Phishing Report](https://blog.checkpoint.com/research/which-brands-are-impersonated-most-inside-the-q2-2026-brand-phishing-report/).
CT stream by [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go).
Developed with mentoring from Claude (Anthropic); `normalize.py`, `pipeline.py` and `store.py` were
written with AI assistance, and the detectors, scoring, ingest pipeline and labeling protocol by me.

## License

MIT. See [`LICENSE`](LICENSE).
