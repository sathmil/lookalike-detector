# Lookalike Domain Detector
> Finds phishing domains that imitate real brands as their security certificates are issued, and warns you in the browser.

![tests](https://github.com/sathmil/lookalike-detector/actions/workflows/tests.yml/badge.svg)

**5,000+** hostnames checked per second · precision **11% → 39%** on new data · lookups under **5 ms** (p95) · **122** tests

`Python` · `Java` · `Spring Boot` · `PostgreSQL` · `JavaScript` · `Docker` · `GitHub Actions`

## What it does

Phishing sites need HTTPS to look trustworthy, so they get a certificate, and trusted certificates are
published in public **Certificate Transparency (CT) logs**, often before the site is used in an attack.
This project reads that stream, flags names built to imitate 24 well-known brands, and shows a warning
when you open a flagged site.

| Hostname | Result | Why |
|---|---|---|
| `paypal-secure-login.com` | flag | brand + phishy words |
| `paypal.com.account-verify.xyz` | flag | real domain placed in front of an attacker's domain |
| `аpple.com` | flag | Cyrillic "а" that looks like a Latin "a" |
| `paypal.my-blog.net` | review | brand in a subdomain, nothing else suspicious |
| `paypal.com` | ignore | the brand's own domain |

Every flag comes with a plain-English reason, so a person can check it.

## How it works

```mermaid
flowchart LR
    A[CT log stream] --> B[Python worker]
    B --> C[(PostgreSQL)]
    C --> D[Java API]
    D --> E[Browser extension]
```

| Part | What it does |
|---|---|
| **Worker** (`src/`) | Removes repeats, runs five detectors, drops names nobody registered, saves the flags |
| **Database** (`db/`) | Stores each flagged name and the reasons for it |
| **API** (`api/`) | `POST /v1/lookup` answers "is this name flagged, and why?"; `GET /health` reports status |
| **Extension** (`extension/`) | Checks each site you open and shows a warning bar if it's flagged |

The five detectors:

| Detector | Catches |
|---|---|
| `allowlist` | the brand's own domains, so they're never flagged |
| `brand_words` | brand plus other words: `paypal-secure-login.com` |
| `subdomain` | brand in front of someone else's domain: `paypal.com.evil.xyz` |
| `typos` | small misspellings: `paypa1.com` |
| `unicode` | lookalike letters from other alphabets: `аpple.com` |

The score is the strongest match, with a bonus when two detectors agree. 0.8 or more is a flag; 0.5 or
more is a review, which is counted but never shown as a warning.

## Results

### Precision

Precision is the share of flags that are right. I measured it on a 1-hour run, fixed the main causes of
false alarms, then measured again on a **new** hour of data. Labeling rules and the test for "improved"
were written down before the second run ([docs/LABELING.md](docs/LABELING.md)).

| | Before | After |
|---|---|---|
| Hostnames in the hour | 19.8M | 17.8M |
| Flags a person would see | 982 | **70** |
| Flags labeled | 200, random sample | all 70 |
| Precision | 10.5–12.7% | **38.6–44.3%** |
| 95% confidence interval | 7.0–18.7% | 28.1–56.7% |

Each precision is a range because uncertain labels are counted once as wrong and once left out.

What caused the false alarms, and the fixes:

* **30% were unregistered `.ph` names.** That registry answers for every name, registered or not. A DNS
  check now compares each name with an invented one and drops exact matches.
* **25% were real words one letter from a brand** (`case` → chase). A typo alone now goes to review.
* **6% were corporate security proxies** (`outlook.com.mcas.ms`), which are now skipped.

Re-scoring the old labels had predicted about 80%. The new run gave 39–44%, because fixes always look
better on the data that inspired them. That's why I measured on new data.

### Speed

| What | Result |
|---|---|
| Worker on the live stream | 5,956 hostnames per second over 5 minutes, no flags lost |
| Detection after profiling | **24× faster**: 595 → 14,285 hostnames per second, identical results |
| API lookup, 20 requests at once | 95% answered in under 5 ms, about 9,000 requests per second |

API speed was measured on one laptop with 100,000 flagged names in the database.

## Key decisions

* **Explainable rules, not a black-box model.** Every flag states its reason, so results can be checked.
* **Warn, don't block.** Many flags are still wrong, so the extension says a site "may be imitating" a
  brand and leaves the choice to you.
* **An outage loses no flags.** If the database goes down, the worker holds flags in memory and saves
  them when it returns.
* **Never fake an "all clear".** If a check fails, the API returns an error and the extension shows "?".
* **DNS checks run in the background**, so a slow answer never holds up the stream.
* **Test the SQL on a real Postgres.** Testcontainers starts a throwaway database for the Java tests.

## Privacy

The extension sends the API the name of each site you visit, though not the page. It's sent in the
request body to keep it out of normal access logs, and the API doesn't store it. Checking locally would
avoid sending it at all; I chose simplicity first.

## How to run it

You need Docker, Python 3.11+, Java 17 and Chrome.

```shell
git clone https://github.com/sathmil/lookalike-detector.git
cd lookalike-detector
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

**1. Start the database and the certificate stream**

```shell
docker compose up -d --wait
docker run -d --name certstream --restart unless-stopped \
  -v "$PWD/ct/config.yaml:/app/config/config.yaml" \
  -p 127.0.0.1:8080:8080 0rickyy0/certstream-server-go
```

**2. Start the worker** (Ctrl+C to stop)

```shell
PYTHONPATH=src python -m detector.worker
```

**3. Start the API** in a second terminal

```shell
cd api && ./mvnw spring-boot:run
```

```shell
curl -H "Content-Type: application/json" -d '{"hostname": "example.com"}' http://localhost:8081/v1/lookup
```

**4. Load the extension:** open `chrome://extensions`, turn on Developer mode, click **Load unpacked**
and choose the `extension` folder.

The research runs and their options are described in [docs/USAGE.md](docs/USAGE.md).

## Tests

All 122 run on every push with GitHub Actions.

| Part | Tests | Run |
|---|---|---|
| Python | 102 | `PYTHONPATH=src pytest` |
| Java | 16 | `cd api && ./mvnw test` (needs Docker) |
| Extension | 4 | `cd extension && npm test` |

## Known limitations

* It runs on one computer and isn't hosted publicly.
* More than half of flags are still false alarms. Known causes include matching `live.com` inside
  `trancemission-live.com`, and brands' own servers on shared hosting.
* The "after" precision comes from 70 flags in one hour, so its interval is wide. The live worker also
  retries failed DNS lookups; that was added later, so its effect on precision hasn't been measured.
* Labels are one person's judgment under written rules. Google Safe Browsing had confirmed only 2 of
  the 70 as malicious.
* It only knows names whose certificates appeared while the worker was running.

## Credits

Brand list from Check Point Research's
[Q2 2026 Brand Phishing Report](https://blog.checkpoint.com/research/which-brands-are-impersonated-most-inside-the-q2-2026-brand-phishing-report/).
Live stream by [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go).

## License

MIT. See [LICENSE](LICENSE).