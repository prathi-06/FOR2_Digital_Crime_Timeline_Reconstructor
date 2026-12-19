"""Benchmark all three implementations from identical raw files and record auditable results."""

import argparse
import hashlib
import json
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from time import perf_counter

from .evaluate import run
from .provenance import input_identity
from .records import TABLES, read_db
from .replay import ROOT, VERSIONS, replay
from .uncertainty import verify


def fingerprints(path):
    with closing(
        sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    ) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return {
            name: hashlib.sha256(
                "\n".join(
                    sorted(
                        json.dumps(row, ensure_ascii=True)
                        for row in conn.execute("select * from " + name)
                    )
                ).encode()
            ).hexdigest()
            for name in TABLES
            if name != "run_metrics"
        }


def file_hash(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def measure(out, repeats):
    if repeats < 2:
        raise ValueError("Use at least two runs for reproducibility")
    out.mkdir(exist_ok=True, parents=True)
    data = ROOT / "data"
    evidence = [*sorted((data / "cases").glob("*/*")), data / "source_profiles.yaml"]
    info = {
        "python": platform.python_version(),
        "platform": platform.system(),
        "runs_per_version": repeats,
        "evidence": {p.relative_to(ROOT).as_posix(): file_hash(p) for p in evidence},
        "versions": {},
    }
    initial = read_db(data / "chronotrust.db")
    for s in initial.sources.values():
        assert file_hash(data / "cases" / s["file_name"]) == s["sha256"]
    for version, code in VERSIONS.items():
        for doc in ["schema.sql", "CONTRACT.md"]:
            assert file_hash(code / doc) == file_hash(ROOT / doc)
        path = code / "data/chronotrust.db"
        assert input_identity(read_db(path)) == input_identity(initial)
        info["versions"][version] = {
            "db_sha256": file_hash(path),
            "tables": fingerprints(path),
            "runs": [],
        }
    with tempfile.TemporaryDirectory() as tmp:
        for n in range(repeats):
            order = list(VERSIONS)
            offset = n % len(order)
            for version in order[offset:] + order[:offset]:
                db = Path(tmp) / f"{version}_{n}.db"
                start = perf_counter()
                timing = replay(version, db, poison=n % 2 == 1)
                timing["isolated_wall_s"] = perf_counter() - start
                timing["truth_file"] = "invalid decoy" if n % 2 else "absent"
                timing["wall_events_per_second"] = (
                    timing["event_count"] / timing["isolated_wall_s"]
                )
                result = info["versions"][version]
                if fingerprints(db) != result["tables"]:
                    raise ValueError(f"Non-reproducible replay for {version}")
                result["runs"].append(timing)
        # Use the same independent scenarios against separate module roots.
        for version in ("v2", "final"):
            code = VERSIONS[version]
            script = "import sys,runpy;sys.path[:0]=sys.argv[1:];runpy.run_module('eval.scenarios',run_name='__main__')"
            res = subprocess.run(
                [sys.executable, "-I", "-B", "-c", script, str(code), str(ROOT)],
                check=True,
                cwd=tmp,
                capture_output=True,
                text=True,
            )
            (out / f"{version}_probes.json").write_text(res.stdout, encoding="utf8")
    info["uncertainty_check"] = verify(data)
    truth = data / "ground_truth.json"
    info["truth_sha256"] = file_hash(truth)
    for version, record in info["versions"].items():
        record["medians"] = {
            k: statistics.median(r[k] for r in record["runs"])
            for k in (
                "elapsed_s",
                "events_per_second",
                "isolated_wall_s",
                "wall_events_per_second",
            )
        }
        record["evaluation"] = run(
            read_db(VERSIONS[version] / "data/chronotrust.db"), truth
        )
        print(version, record["medians"])
    (out / "comparison.json").write_text(
        json.dumps(info, indent=2, allow_nan=False) + "\n", encoding="utf8"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, default=Path("replay/benchmarks"))
    p.add_argument("--repeats", type=int, default=5)
    args = p.parse_args()
    measure(args.out, args.repeats)
