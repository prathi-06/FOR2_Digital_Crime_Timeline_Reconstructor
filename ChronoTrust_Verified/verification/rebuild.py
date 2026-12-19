"""Run from project root. Can also target an unmodified Expanded checkout via PYTHONPATH."""

import hashlib
import json
import platform
import sqlite3
import sys
import tempfile
import time
from collections import defaultdict
from contextlib import closing
from pathlib import Path
from statistics import median

from eval.benchmark import fingerprints
from eval.evaluate import _sample_eligible_pairs, evaluate
from eval.metrics import validate
from eval.records import read_db
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning


def rebuild(base, dest, public=False):
    raw = base / "converted" if public else base / "cases"
    profile = base / "source_profiles.yaml"
    shipped = base / ("chronotrust_public.db" if public else "chronotrust.db")
    f0 = fingerprints(shipped)
    measurements = []
    for repeat in range(3):
        t = time.perf_counter()
        config, records = ingest_dataset(profile, raw, dest, "schema.sql")
        run_forensic_reasoning(dest, config, records)
        measurements.append(time.perf_counter() - t)
        sig = fingerprints(dest)
        if repeat:
            assert sig == expected
        expected = sig
    with closing(sqlite3.connect(dest)) as conn:
        for f, h in conn.execute("select file_name,sha256 from sources"):
            assert hashlib.sha256((raw / f).read_bytes()).hexdigest() == h
    result = dict(
        events=len(records),
        source_hashes_checked=len(config.sources),
        rebuild_seconds=measurements,
        reconstruction_eps=len(records) / median(measurements),
        changed_tables=[k for k in sig if sig[k] != f0[k]],
        logical_hashes=sig,
    )
    if public:
        return result
    db = read_db(dest)
    truth = json.loads((base / "ground_truth.json").read_bytes())
    for tag, limit in [("exact", None), ("default", 250000)]:
        t = time.perf_counter()
        res = evaluate(db, truth, max_exact_pairs=limit)
        result[tag + "_seconds"] = time.perf_counter() - t
        result[tag] = res
        if res["evaluation_mode"] == "exact":
            if tag == "exact" and res["total_possible_pairs"] <= 250000:
                break
        else:
            cases = defaultdict(list)
            for i, c in db.cases.items():
                cases[c].append(i)

            def draw(groups):
                pairs = _sample_eligible_pairs(groups, validate(db, truth), 50000, 42)[
                    0
                ]
                return {tuple(sorted(p)) for _, rows in pairs for p in rows}

            a = draw(cases)
            assert len(a) == res["sample_size"] and a == draw(cases)
            result["sample_events"] = len({i for p in a for i in p})
            result["sample_id_order_invariant"] = a == draw(
                {k: v[::-1] for k, v in cases.items()}
            )
            result["sample_sha256"] = hashlib.sha256(
                json.dumps(sorted(a)).encode()
            ).hexdigest()
    return result


if __name__ == "__main__":
    out = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as tmp:
        data = dict(machine=platform.platform(), python=sys.version)
        for n in [100, 500, 1000, 5000, 10000, "public"]:
            base = Path("datasets") / (
                "public" if n == "public" else "synthetic/scale_" + str(n)
            )
            res = rebuild(base, Path(tmp) / "run.db", n == "public")
            data[str(n)] = res
            print(
                n,
                res["changed_tables"],
                res["rebuild_seconds"],
                res.get("exact_seconds"),
                flush=True,
            )
            out.write_text(json.dumps(data, indent=2, allow_nan=False), encoding="utf8")
