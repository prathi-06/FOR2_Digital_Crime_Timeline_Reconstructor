"""Create portable sample exports for all records plus the contradictions case."""

import argparse
from pathlib import Path

from export.report import report
from export.timesketch import csv_text, manifest_csv

from .evaluate import run
from .provenance import comparison_for
from .records import read_db

ROOT = Path(__file__).resolve().parents[1]


def write_samples(out):
    out = Path(out)
    out.mkdir(exist_ok=True, parents=True)
    db = read_db(ROOT / "data/chronotrust.db")
    key = ROOT / "data/ground_truth.json"
    scores = run(db, key)
    scores["comparison"] = comparison_for(db, key, ROOT, scores)
    case = "case_contradictions"
    sources = [s for s, r in db.sources.items() if r["case_id"] == case]
    if not sources:
        raise ValueError("Bundled example case missing")
    (out / "investigation.html").write_text(
        report(db, case, sources, results=scores), encoding="utf-8"
    )
    (out / "timesketch.csv").write_bytes(csv_text(db, sorted(db.events)).encode())
    (out / "manifest.csv").write_bytes(manifest_csv(db, sorted(db.events)).encode())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, default=Path("replay/samples"))
    write_samples(p.parse_args().out)
