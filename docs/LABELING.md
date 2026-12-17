# Labeling rules

Frozen before any sampled domain was looked at. Do not edit after labeling starts;
if a rule turns out to be wrong, note it in "Deviations" at the bottom instead.

## Sample

- Run 2 (1h baseline, commit 6326ff4, 2026-12-16 19:20–20:20 UTC).
- Unit: one hostname. Group = its worst outcome (flag beats review).
- 200 flagged hosts (of 982) and 50 review-only hosts (of 18,573), drawn uniformly
  at random by `scripts/sample.py --seed 20261216`. Sample files are committed before labeling.
- Sample files show hostname and brand only, never score or detector, so the label
  isn't influenced by how confident the detector was.
- Label within 48 hours of the run end (by 2026-12-18 20:20 UTC).

## Evidence: passive lookups only

Never open a sampled site directly. Allowed:
- whois / DNS (registrant, name servers, does it resolve)
- crt.sh (certificate history)
- VirusTotal and Google Safe Browsing site status: look up only, never submit
- urlscan.io: search existing scans only, never submit (submissions are public)
- a search engine (is this a real business, product, person, or word?)

Record the single best link in `evidence_url` and the rule ID in `rule`.

## Labels: apply rules in this order, first match wins

**Legitimate**
- L1 Registrant or official documentation shows the brand owns the domain.
- L2 A real, unrelated entity explains the name (business, product, place, person,
  ordinary word), e.g. case.edu, OpenAM, a shop called "Chaser".

**Malicious**
- M1 VirusTotal: 2 or more engines flag it as malicious or phishing.
- M2 Google Safe Browsing reports it unsafe.
- M3 An existing urlscan screenshot shows a page imitating the brand (login, payment,
  support) that the brand doesn't operate.

**Impersonation** (no evidence of harm yet, but built to imitate the brand)
- I1 Contains the brand, or one edit from it, plus an account/action word
  (login, verify, secure, account, support, help, billing, auth, update, wallet, recovery).
- I2 Contains the brand's official domain inside someone else's domain (paypal.com.evil.xyz).
- I3 Unicode homograph of the brand.
- Only if L1/L2 found no legitimate explanation.

**Parked**
- P1 Shows a parking / for-sale page and the name doesn't meet I1–I3.

**Uncertain**
- U1 None of the above can be established. Use it honestly; don't force a label.

## Precision (computed in analysis, not while labeling)

- Headline (impersonation counts as correct):
  (malicious + impersonation) / n, and the same with uncertain excluded from n.
  Reported as a range: lower = uncertain counted wrong, upper = uncertain excluded.
- Strict: malicious / n, same range.
- 95% Wilson interval on each. Flags and reviews reported separately.

## Deviations

- 2026-12-16, before any labeling: reduced the review sample from 100 to 50 to save time
  for flags. Only the first 50 rows of labels/run2_review.csv are labeled; rows are in
  random draw order, so they are a uniform random sample. The 100-row file is unchanged.
- 2026-12-16, while labeling flag row 3: added rule N1, checked before all others.
  N1 Not registered: the registrable domain has no NS records and resolves exactly like an
  invented name in the same suffix (registry wildcard to a parking server) -> label
  "parked", rule N1. Nobody controls content there, so it counts as an incorrect flag.
  Applied to every row, including rows labeled before it was added.
- 2026-12-17: N1 narrowed. It now requires a registry wildcard (the domain and an invented
  name both resolve, to the same addresses). Three rows where both were NXDOMAIN had been
  labeled N1 by mistake (apply-trust.cards, www.apply-trust.cards, netflixcrypto.netcrypto.team);
  they existed at issuance and are gone now, so they are labeled by the other rules instead.
- 2026-12-17: VirusTotal (M1) not run. Malicious evidence comes only from manual Google Safe
  Browsing lookups (M2) and existing urlscan scans (M3), checked for rows that reach the
  impersonation step. Strict precision is therefore a lower bound.
- 2026-12-17: L1 evidence also includes certificates issued by the brand's own issuing CA
  (seen in the run's `domains.issuer`), since only the brand can obtain those.