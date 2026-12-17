"""
Turn one run's labels into precision numbers, false-alarm causes and CSV results.

Run: PYTHONPATH=src python scripts/analyze.py --run 2 --review-rows 50

Reads   labels/run<N>_flag.csv, labels/run<N>_review.csv (first --review-rows rows), data/detector.db
Prints  a report; writes results/run<N>_*.csv (commit these: they back every number you report)

Definitions follow docs/LABELING.md:
  headline precision: (malicious + impersonation) / n
  strict precision:   malicious / n
  each as a range: low = uncertain counted wrong (n = all), high = uncertain left out (n = all - uncertain)
  each with a 95% Wilson interval
"""

import argparse
import collections
import csv
import math
import sqlite3
from pathlib import Path

import tldextract

EXTRACT = tldextract.TLDExtract(include_psl_private_domains=True)
LABELS = ("malicious", "impersonation", "legitimate", "parked", "uncertain")
Z = 1.96   # 95% confidence


# ---------- statistics ----------

def wilson(k: int, n: int) -> tuple[float, float]:
    """95% Wilson interval for k successes out of n.

    Better than "p ± 1.96·sqrt(p(1-p)/n)" for small counts: it never goes below 0 or
    above 1, and stays sensible when k is 0 or close to it (strict precision here is 3/200).
    """
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    center = (p + Z * Z / (2 * n)) / (1 + Z * Z / n)
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / (1 + Z * Z / n)
    return (max(0.0, center - half), min(1.0, center + half))


def precision_rows(group: str, counts: collections.Counter) -> list[dict]:
    """Headline and strict precision, each with uncertain counted wrong (low) and left out (high)."""
    n_all = sum(counts.values())
    n_sure = n_all - counts["uncertain"]
    rows = []
    for name, correct in (("headline", counts["malicious"] + counts["impersonation"]),
                          ("strict", counts["malicious"])):
        for bound, n in (("low (uncertain = wrong)", n_all), ("high (uncertain left out)", n_sure)):
            lo, hi = wilson(correct, n)
            rows.append({"group": group, "precision": name, "bound": bound, "correct": correct,
                         "n": n, "value": round(correct / n, 4) if n else 0.0,
                         "ci95_low": round(lo, 4), "ci95_high": round(hi, 4)})
    return rows


# ---------- labels ----------

def read_labels(path: Path, limit: int | None = None) -> list[dict]:
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    rows = rows[:limit] if limit else rows
    missing = [r["hostname"] for r in rows if r["label"].strip() not in LABELS]
    if missing:
        # a precision number from a half-labeled sample would be wrong: refuse instead
        raise SystemExit(f"{path}: {len(missing)} rows unlabeled or with an unknown label, e.g. {missing[:3]}")
    return rows


def cause(row: dict) -> str:
    """What a false alarm has in common with others: the shared domain or hosting platform.

    Data-driven on purpose (no hand-written categories), so anyone rerunning gets the same groups.
    """
    ext = EXTRACT(row["hostname"])
    if row["rule"] == "N1":
        # group by top-level domain, so .ph, .com.ph and .net.ph count as one cause
        return f"unregistered .{ext.suffix.rsplit('.', 1)[-1]} names (registry wildcard)"
    if ext.is_private:
        return f"*.{ext.suffix} (hosting platform)"
    return ext.top_domain_under_public_suffix


# ---------- run totals from the database ----------

def run_summary(db: str, run_id: int) -> dict:
    conn = sqlite3.connect(db)
    started, ended, note = conn.execute(
        "SELECT started_at, ended_at, note FROM runs WHERE id = ?", (run_id,)).fetchone()
    totals = conn.execute(
        "SELECT SUM(certs), SUM(hostnames), SUM(unique_new), SUM(junk) FROM stats WHERE run_id = ?",
        (run_id,)).fetchone()
    stored = dict(conn.execute(
        "SELECT r.outcome, COUNT(DISTINCT r.hostname) FROM results r JOIN domains d USING (hostname)"
        " WHERE d.run_id = ? GROUP BY r.outcome", (run_id,)).fetchall())
    return {"run": run_id, "note": note, "started_at": started, "ended_at": ended,
            "certificates": totals[0], "hostnames": totals[1], "unique": totals[2], "junk": totals[3],
            "flagged_hosts": stored.get("flag", 0), "reviewed_hosts": stored.get("review", 0)}


# ---------- output ----------

def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def main() -> None:
    p = argparse.ArgumentParser(description="Precision and false-alarm causes for one labeled run.")
    p.add_argument("--run", type=int, required=True)
    p.add_argument("--review-rows", type=int, default=None, help="only the first N review rows were labeled")
    p.add_argument("--db", default="data/detector.db")
    args = p.parse_args()

    groups = {
        "flag": read_labels(Path(f"labels/run{args.run}_flag.csv")),
        "review": read_labels(Path(f"labels/run{args.run}_review.csv"), args.review_rows),
    }
    out = Path("results")

    # 1. run totals: the denominators
    summary = run_summary(args.db, args.run)
    write_csv(out / f"run{args.run}_summary.csv", [summary])
    print(f"Run {args.run} ({summary['note']}), {summary['started_at']} to {summary['ended_at']}")
    print(f"  {summary['hostnames']:,} hostnames, {summary['unique']:,} unique, "
          f"{summary['flagged_hosts']:,} flagged hosts, {summary['reviewed_hosts']:,} reviewed hosts\n")

    precision, label_counts, causes = [], [], []
    for group, rows in groups.items():
        counts = collections.Counter(r["label"].strip() for r in rows)
        by_rule = collections.Counter((r["label"].strip(), r["rule"].strip()) for r in rows)

        # 2. labels
        print(f"{group.upper()} sample (n = {len(rows)})")
        for label in LABELS:
            rules = ", ".join(f"{ru} {c}" for (l, ru), c in sorted(by_rule.items()) if l == label)
            print(f"  {label:14} {counts[label]:4}  ({rules})" if counts[label] else f"  {label:14} {0:4}")
        for (label, rule), c in sorted(by_rule.items()):
            label_counts.append({"group": group, "label": label, "rule": rule, "count": c,
                                 "share": round(c / len(rows), 4)})

        # 3. precision
        rows_p = precision_rows(group, counts)
        precision += rows_p
        for name in ("headline", "strict"):
            low, high = [r for r in rows_p if r["precision"] == name]
            print(f"  {name} precision: {pct(low['value'])} to {pct(high['value'])}"
                  f"   (95% CI {pct(low['ci95_low'])} to {pct(high['ci95_high'])})")

        # 4. what the false alarms have in common (legitimate + parked = the detector was wrong)
        wrong = [r for r in rows if r["label"].strip() in ("legitimate", "parked")]
        top = collections.Counter(cause(r) for r in wrong).most_common()
        print(f"  false alarms: {len(wrong)}; most common causes:")
        for c, k in top[:6]:
            print(f"    {k:4}  {pct(k / len(rows)):>6} of sample  {c}")
        for c, k in top:
            causes.append({"group": group, "cause": c, "count": k, "share_of_sample": round(k / len(rows), 4)})
        print()

    write_csv(out / f"run{args.run}_precision.csv", precision)
    write_csv(out / f"run{args.run}_labels.csv", label_counts)
    write_csv(out / f"run{args.run}_false_alarm_causes.csv", causes)
    print(f"wrote {out}/run{args.run}_summary.csv, _precision.csv, _labels.csv, _false_alarm_causes.csv")


if __name__ == "__main__":
    main()
