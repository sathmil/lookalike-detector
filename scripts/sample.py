"""
Draw the random labeling sample for one run and write it to CSV files.

Run: PYTHONPATH=src python scripts/sample.py --run 2 --flags 200 --reviews 100 --seed 20261216

Writes labels/run<N>_flag.csv and labels/run<N>_review.csv with empty label columns.
Refuses to overwrite: once labeling starts, those files hold your work.
"""

import argparse
import csv
import random
import sqlite3
import sys
from pathlib import Path


def pool(conn: sqlite3.Connection, run_id: int, outcome: str) -> list[tuple[str, str]]:
    """Every distinct hostname in this run whose worst outcome is `outcome`, with its brands.

    A host flagged for one brand and reviewed for another belongs to the flag group only.
    """
    # this clause only applies to the review group: drop hosts that were also flagged
    not_flagged = ("" if outcome == "flag" else
                   "AND r.hostname NOT IN (SELECT hostname FROM results WHERE outcome = 'flag')")
        # drop names nobody registered (python -m detector.dnscheck; see docs/LABELING.md N1)
    sql = f"""
        SELECT r.hostname, group_concat(r.brand, ' ')
        FROM results r JOIN domains d USING (hostname)
        WHERE d.run_id = ? AND r.outcome = ? {not_flagged}
          AND r.hostname NOT IN (SELECT hostname FROM dns WHERE status = 'wildcard')
        GROUP BY r.hostname
        ORDER BY r.hostname"""
    # ORDER BY: a fixed order before sampling, so the same seed always picks the same hosts
    return conn.execute(sql, (run_id, outcome)).fetchall()


def main() -> None:
    p = argparse.ArgumentParser(description="Draw the random labeling sample for one run.")
    p.add_argument("--run", type=int, required=True, help="run id from the runs table")
    p.add_argument("--flags", type=int, default=200, help="how many flagged hosts to sample")
    p.add_argument("--reviews", type=int, default=100, help="how many review-only hosts to sample")
    p.add_argument("--seed", type=int, required=True, help="fixed seed: anyone can redraw the same sample")
    p.add_argument("--db", default="data/detector.db")
    args = p.parse_args()

    groups = {"flag": args.flags, "review": args.reviews}
    outputs = {g: Path("labels") / f"run{args.run}_{g}.csv" for g in groups}
    # check both files before writing either, so a refusal leaves nothing half-done
    for out in outputs.values():
        if out.exists():
            sys.exit(f"{out} already exists; refusing to overwrite labels")

    conn = sqlite3.connect(args.db)
    checked = conn.execute("SELECT count(*) FROM dns JOIN domains USING (hostname) WHERE run_id = ?",
                           (args.run,)).fetchone()[0]
    if checked == 0:
        sys.exit(f"run {args.run} has no DNS check yet; first run: "
                 f"PYTHONPATH=src python -m detector.dnscheck --run {args.run}")
    rng = random.Random(args.seed)   # its own generator: nothing else can disturb the draw
    Path("labels").mkdir(exist_ok=True)
    for group, k in groups.items():
        hosts = pool(conn, args.run, group)
        picked = rng.sample(hosts, min(k, len(hosts)))   # uniform, without repeats
        with outputs[group].open("w", newline="") as f:
            w = csv.writer(f)
            # only hostname and brands: no score or detector (blind labeling)
            w.writerow(["hostname", "brands", "label", "rule", "evidence_url", "notes"])
            for host, brands in picked:
                w.writerow([host, brands, "", "", "", ""])
        print(f"{group}: sampled {len(picked)} of {len(hosts)} -> {outputs[group]}")


if __name__ == "__main__":
    main()