"""Check sampled scores with the full event graph and independent SQL oracle."""

import hashlib
import json
import sqlite3
import sys
from collections import defaultdict
from contextlib import closing
from datetime import datetime
from pathlib import Path

from eval.evaluate import _sample_eligible_pairs

try:
    from .oracle import check, compare
except ImportError:
    from oracle import check, compare


def audit(results):
    for size in ("5000", "10000"):
        base = Path("datasets/synthetic/scale_" + size)
        database = base / "chronotrust.db"
        truth = json.loads((base / "ground_truth.json").read_bytes())
        cases = defaultdict(list)
        with closing(sqlite3.connect(database)) as c:
            for i, k in c.execute(
                "SELECT e.event_id,s.case_id FROM events e JOIN sources s ON e.source_id=s.source_id ORDER BY e.rowid"
            ):
                cases[k].append(i)
        times = {
            e["event_id"]: (datetime.fromisoformat(e["true_utc"]), e["true_rank"])
            for e in truth["events"]
        }
        rows, pop, k = _sample_eligible_pairs(cases, times, 50000, 42)
        pairs = {tuple(sorted(p)) for _, ps in rows for p in ps}
        digest = hashlib.sha256(json.dumps(sorted(pairs)).encode()).hexdigest()
        assert digest == results[size]["sample_sha256"] and len(pairs) == k
        assert all(
            times[a][0] != times[b][0] and times[a][1] != times[b][1] for a, b in pairs
        )
        independent = check(database, truth, pairs)
        compare(independent, results[size]["default"])
        assert independent["events_in_scored_pairs"] == results[size]["sample_events"]
        print(size, k, digest, "all five sampled methods match")


if __name__ == "__main__":
    audit(json.loads(Path(sys.argv[1]).read_bytes()))
