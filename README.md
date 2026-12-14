# Lookalike domain detector

Detects domains that imitate a brand (combosquatting, brand-in-subdomain, typos, Unicode homographs).
One shared detection core feeds two outputs: a measurement pipeline over Certificate Transparency logs, and a browser extension.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest
```

At M0 every detection test fails with `NotImplementedError`. That is expected. Only `test_store` passes.

Run one milestone at a time:

```bash
pytest -k normalize   # M1: normalize()
pytest -k M1          # M1: junk handling end to end
pytest -k M2          # M2: allowlist, brand + words, subdomain, scoring
pytest -k M3          # M3: typos, Unicode
```

## Layout

| Path | What | Written by |
| --- | --- | --- |
| `src/detector/normalize.py` | hostname to `Normalized` | Sathmi |
| `src/detector/detectors/*.py` | the five detectors | Sathmi |
| `src/detector/score.py` | matches to outcome | Sathmi |
| `src/detector/types.py` | shared data types | assisted (from the spec) |
| `src/detector/pipeline.py` | glue: normalize, detect, score | assisted |
| `src/detector/store.py`, `db/schema.sql` | SQLite setup | assisted |
| `tests/` | test runner (assisted); test cases (Sathmi's decisions) | both |
| `config/brands.json` | watched brands + official domains | Sathmi |

## Authorship

Files marked "assisted" were generated with AI help and contain no detection logic. All detection logic is written by me.
