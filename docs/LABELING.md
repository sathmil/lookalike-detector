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

## Run 3: measuring the fixes

Written 2026-12-17, before run 3 started. Run 3 measures fixes that were designed by looking
at the run 2 sample, so they must be measured on new data: an estimate on run 2 itself would be
optimistic (the in-sample simulation gave 79–86%, which is not a result).

**Run**
- Code: identical to commit af1214a (typos fix, security proxy suffixes, verified brand
  infrastructure, DNS check). Commits after af1214a may change documentation only. Any code change
  before labeling ends is a deviation and is recorded below.
- 1 hour, same stream and the same 24 brands, started at about the same time of day as run 2
  (19:20 UTC) if possible; the actual start is recorded in the runs table.
- Fresh database `data/run3.db`, with run id 3. A shared database would keep the run 2 run id for
  any hostname seen again, and leave those out of run 3, so the two runs would sample different
  populations.

**Sample**
- DNS check (`python -m detector.dnscheck`) within 2 hours of the run end. Hostnames marked
  `wildcard` are out of the population, which is what the fixed system shows a person.
- 200 flagged hosts and 50 review-only hosts, drawn by `scripts/sample.py --seed 20261217`.
  Sizes match what was labeled in run 2. Sample files are committed before labeling.
- Same blind format: hostname and brand only.
- Label within 48 hours of the run end.

**Labeling**
- The rules above, with every run 2 deviation applied: N1 requires a registry wildcard, M1 is
  not run (strict precision is a lower bound), and a brand's own issuing CA counts as L1 evidence.
- autolabel.py starts from an empty cache, so no DNS or whois answer from run 2 is reused.
- No run 2 label is copied, even for a hostname that appears in both samples.

**Analysis, decided now**
- Primary result: headline precision of flags (low to high bound), with 95% Wilson intervals,
  run 3 against run 2 (10.5–12.7%; intervals 7.0–15.5% and 8.5–18.7%).
- "Precision improved" is claimed only if the lower end of run 3's lower-bound interval is
  above 18.7% (the top of run 2's upper-bound interval). Otherwise both numbers are reported
  and no improvement is claimed.
- Also reported: strict precision, flags and review hosts per hour (before and after the DNS
  check), how many hosts the DNS check removed, and the false-alarm causes.
- Check on Fix 3: if more than 5% of sampled flags are still labeled N1, the DNS check missed
  names and that is reported as a finding, not fixed and rerun.
- Run 3 can differ from run 2 for reasons other than the fixes (a different day's traffic).
  The comparison is reported as "on a later hour of the same stream," not as a controlled
  experiment.

**Run 3 deviations**
- 2026-12-17, before any sampling: first attempt (started 15:46 UTC) discarded. The ingest process ended 
  at 38 minutes, and the stream delivered about 29,000 hostnames a minute against about 300,000 in run 2, 
  because the stream server kept restarting its connections to several CT logs (Starbucks wifi was bad). 
  Server restarted, rate checked, run repeated into a new data/run3.db.
- 2026-12-17, at sampling: only 70 flagged hosts remained after the DNS check (432 flagged,
  362 marked wildcard, all .ph), fewer than the planned 200, so sample.py took all 70. The
  flag group is a census of the run; Wilson intervals are still reported (n = 70), and the
  decision rule is unchanged. Review sample: 50 of 7,376, as planned.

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