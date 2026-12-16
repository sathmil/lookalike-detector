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

Run one milestone at a time:

```bash
pytest -k normalize   # M1: normalize()
pytest -k M1          # M1: junk handling end to end
pytest -k M2          # M2: allowlist, brand + words, subdomain, scoring
pytest -k M3          # M3: typos, Unicode
pytest -k M4          # M4: fixes from the brand list review (private suffixes, short brands, brand + phishy word)
pytest -k M5          # M5: live CT data (brand-owned infrastructure, fast exit edge cases)
```

## Layout

| Path | What |
| --- | --- |
| `src/detector/normalize.py` | hostname to `Normalized` |
| `src/detector/detectors/*.py` | the five detectors |
| `src/detector/score.py` | matches to outcome |
| `src/detector/types.py` | shared data types |
| `src/detector/pipeline.py` | glue: normalize, detect, score |
| `src/detector/store.py`, `db/schema.sql` | SQLite setup |
| `tests/` | test runner and test cases |
| `config/brands.json` | watched brands + official domains |
