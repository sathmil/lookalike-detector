# Usage

Setup, options and queries for the Lookalike Domain Detector.
For the overview and results, see the [README](../README.md).

## Setup

Requires Python 3.11+.

```shell
git clone https://github.com/sathmil/lookalike-detector.git
cd lookalike-detector
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

On first use, `tldextract` may download the Public Suffix List.

Every command below is run from the repository root, with the virtual environment active.
`PYTHONPATH=src` tells Python where the `detector` package is.

## Tests

```shell
PYTHONPATH=src pytest
```

Runs the full suite (62 tests, under a second, no network needed).

Test ids start with the milestone, so you can run one group at a time:

```shell
pytest -k normalize   # M1: normalize()
pytest -k M1          # M1: junk handling end to end
pytest -k M2          # M2: allowlist, brand + words, subdomain, scoring
pytest -k M3          # M3: typos, Unicode
pytest -k M4          # M4: fixes from the brand list review
pytest -k M5          # M5: live CT data (brand-owned infrastructure, fast exit edge cases)
```

Detection cases live in `tests/cases.json` as plain data: hostname, brands, expected outcome, and the
detector expected to fire. To add a case, add a line there.

## Checking a single hostname

```shell
PYTHONPATH=src python -c "from detector.pipeline import detect; print(detect('paypal-secure-login.com'))"
```

`detect()` returns `{brand: Result}` for every brand with at least one match, an empty dict if nothing
matched, or `None` if the input isn't a valid hostname.

## Watched brands

Brands and their official domains are in `config/brands.json`. A brand's official domains are never
flagged for that brand.

Before adding an official domain, verify that the brand owns it: check the whois registrant or the
brand's own documentation. Don't rely on DNS name servers alone; anyone hosting with AWS gets `awsdns`
name servers, for example.

## Live stream setup (Docker)

The live data comes from [certstream-server-go](https://github.com/d-Rickyy-b/certstream-server-go),
which follows the public CT logs and serves new certificates over a websocket.

Start it once; it restarts with Docker:

```shell
docker run -d --name certstream --restart unless-stopped \
  -v "$PWD/ct/config.yaml:/app/config/config.yaml" \
  -p 127.0.0.1:8080:8080 0rickyy0/certstream-server-go
```

* `-v` mounts this repo's `ct/config.yaml` into the container.
* `-p 127.0.0.1:8080:8080` makes it reachable only from this machine.

Check it's running (status should be "Up"):

```shell
docker ps
```

Peek at the stream:

```shell
python scripts/peek_stream.py
```

Stop or remove it:

```shell
docker stop certstream
docker rm certstream
```

**Note:** right after connecting, the server first sends a backlog of recent certificates, so the
first minute or two runs faster than normal. Use runs of 15 minutes or more for real measurements.

## Running the live detector

```shell
PYTHONPATH=src python -m detector.ingest --minutes 60 --note "1h run"
```

Prints a progress line once a minute and a summary at the end. Flagged and reviewed hostnames are
saved to the database. Press Ctrl+C to stop early; everything pending is still saved.

For long runs on a Mac, keep the computer awake and save the output to a log:

```shell
caffeinate -i env PYTHONPATH=src python -m detector.ingest --minutes 60 --note "1h run" 2>&1 | tee data/run.log
```

### Options

#### --minutes
Type: `Number`
Default: none (run until Ctrl+C)

Stop after this many minutes.

#### --url
Type: `String`
Default: `ws://127.0.0.1:8080/`

The certstream websocket to read from.

#### --db
Type: `String`
Default: `data/detector.db`

SQLite database file. Created if it doesn't exist.

#### --note
Type: `String`
Default: none

Saved with the run in the `runs` table, e.g. `"1h baseline"`.

### What the summary numbers mean

| Number | Meaning |
|---|---|
| certificates | certificate messages received |
| hostnames | every hostname received, repeats included |
| unique | hostnames not seen in the previous 5–10 minutes |
| junk | unique hostnames that aren't valid domains |
| flagged / reviewed | unique hostnames whose worst outcome was a flag / a review |

These definitions are tested in `tests/test_ingest.py` (`test_process_counts_and_stores`).

The flagged and reviewed counters can be slightly higher than the number of distinct hostnames stored,
because a hostname that returns after the 5–10 minute window is counted again but stored once.
For flagged hosts, use the database count.

## Measuring throughput

```shell
PYTHONPATH=src python scripts/bench_detect.py
```

Collects 60 seconds of live hostnames, then times `detect()` on all of them and prints the headroom
(detect rate divided by stream rate). Headroom above 1 means the detector keeps up with the stream.

## Querying the database

The database is in WAL mode, so you can query it while a run is writing to it.

Runs (a run with an empty `ended_at` crashed or is still running):

```shell
sqlite3 data/detector.db "SELECT * FROM runs;"
```

Totals for one run:

```shell
sqlite3 data/detector.db "SELECT SUM(hostnames), SUM(unique_new), SUM(flagged), SUM(reviewed) FROM stats WHERE run_id = 2;"
```

Top hits with their certificate issuer:

```shell
sqlite3 data/detector.db "SELECT r.outcome, r.brand, r.hostname, d.issuer FROM results r JOIN domains d USING (hostname) ORDER BY r.score DESC LIMIT 20;"
```

Flags per brand:

```shell
sqlite3 data/detector.db "SELECT brand, COUNT(*) FROM results WHERE outcome = 'flag' GROUP BY brand ORDER BY 2 DESC;"
```

Why a hostname was flagged:

```shell
sqlite3 data/detector.db "SELECT detector, strength, evidence FROM matches WHERE hostname = 'paypal-secure-login.com';"
```

### Tables

| Table | One row per |
|---|---|
| `runs` | ingest run: start, end, stream URL, note |
| `stats` | minute of a run: counts for that minute only (sum them for totals) |
| `domains` | stored hostname: when seen, certificate issue time, issuer, CT log |
| `results` | hostname and brand: score and outcome |
| `matches` | hostname, brand and detector: strength and evidence |
| `labels` | hand-labeled hostname |
| `dns` | DNS check per hostname: registered, wildcard (unregistered), gone, no_ns, unknown, platform |

Full definitions: `db/schema.sql`.

## DNS check (after each run)

```shell
PYTHONPATH=src python -m detector.dnscheck --run 3
```

Looks up every flagged or reviewed domain of the run (about a minute for 3,200 domains) and stores
one status per hostname in the `dns` table. Names that resolve exactly like an invented name under
the same suffix (the `.ph` registry answers for every name) are marked `wildcard` and left out of
labeling samples; `sample.py` refuses to run until the check has. It asks 1.1.1.1 directly, because
home and office resolvers can filter answers. Statuses are explained at the top of
`src/detector/dnscheck.py`.

## Labeling

The rules are in [LABELING.md](LABELING.md). Never open sampled domains directly; use only the passive
lookups listed there.

### Drawing a sample

```shell
PYTHONPATH=src python scripts/sample.py --run 2 --flags 200 --reviews 100 --seed 20261216
```

Writes `labels/run<N>_flag.csv` and `labels/run<N>_review.csv`. Refuses to overwrite existing files,
so labels already entered can't be lost.

#### --run
Type: `Number` (required)

Run id from the `runs` table.

#### --flags / --reviews
Type: `Number`
Default: `200` / `100`

How many flagged and review-only hostnames to sample.

#### --seed
Type: `Number` (required)

The same seed always draws the same sample, so anyone with the database can reproduce it.

#### --db
Type: `String`
Default: `data/detector.db`

### Auto-labeling the mechanical rules

```shell
export VT_API_KEY="your-key"
PYTHONPATH=src python scripts/autolabel.py labels/run2_flag.csv
PYTHONPATH=src python scripts/autolabel.py labels/run2_review.csv --rows 50
```

Fills in rows decided by a fixed rule (not registered, owned by the brand, flagged by VirusTotal) and
writes suggestions plus the facts it found for the rest, marked `TODO` in the notes column.
Rows that already have a label are never changed, so it's safe to rerun.

* The VirusTotal key comes from a free account at virustotal.com. Keep it in the environment, never
  in code. Without it, the VirusTotal check is skipped.
* The free tier allows 4 lookups a minute, so a full sample takes about 40 minutes.
* Answers are cached in `data/autolabel_cache.json`, so reruns use no API quota.

#### --rows
Type: `Number`
Default: all rows

Only process the first N rows (the sample is in random order, so the first N are a random sample).

## Project layout

| Path | What |
|---|---|
| `src/detector/normalize.py` | hostname to `Normalized` (Unicode decoding, public suffix split) |
| `src/detector/detectors/` | the five detectors |
| `src/detector/score.py` | matches to score and outcome |
| `src/detector/pipeline.py` | `detect()`: normalize, run detectors, score |
| `src/detector/ingest.py` | live ingest: parse, remove repeats, detect, save, count |
| `src/detector/store.py`, `db/schema.sql` | SQLite setup and tables |
| `src/detector/types.py` | shared data types |
| `config/brands.json` | watched brands and their official domains |
| `ct/config.yaml` | certstream server configuration |
| `scripts/` | stream peek, benchmark, labeling sample, auto-labeling |
| `docs/LABELING.md` | labeling rules |
| `labels/` | labeling samples, committed before labeling |
| `tests/` | tests and test cases |