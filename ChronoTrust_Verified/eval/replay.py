"""Rebuild from supplied files in a new directory. The runner never loads answer keys."""

import argparse
import json
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from time import perf_counter
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = {"v1": ROOT / "baseline/v1", "v2": ROOT / "baseline/v2", "final": ROOT}


def _worker(version):
    def block_ground_truth(event, args):
        if event == "open" and "ground_truth" in str(args[0]).lower():
            raise RuntimeError("Answer key access during reconstruction")

    sys.addaudithook(block_ground_truth)
    code = VERSIONS[version]
    sys.path.insert(0, str(code))
    from ingest.pipeline import ingest_dataset
    from trust.engine import run_forensic_reasoning

    dest = Path("chronotrust.db")
    if dest.exists():
        raise FileExistsError(dest)
    start = perf_counter()
    config, records = ingest_dataset(
        "source_profiles.yaml", "cases", dest, code / "schema.sql"
    )
    run_forensic_reasoning(dest, config, records)
    duration = perf_counter() - start
    with closing(sqlite3.connect(dest)) as conn:
        conn.execute(
            "insert into run_metrics values(?,?,?)",
            ("replay_" + uuid4().hex, len(records), duration),
        )
        conn.commit()
    print(
        json.dumps(
            {
                "event_count": len(records),
                "elapsed_s": duration,
                "events_per_second": len(records) / duration,
            }
        )
    )


def replay(version, out, poison=False):
    """Run the selected implementation in its own isolated interpreter and working directory."""
    out = Path(out)
    if out.exists():
        raise FileExistsError(f"Choose a new output path. File exists at {out}")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        shutil.copytree(ROOT / "data/cases", folder / "cases")
        shutil.copyfile(
            ROOT / "data/source_profiles.yaml", folder / "source_profiles.yaml"
        )
        if poison:
            (folder / "ground_truth.json").write_text('{"events":"DO NOT READ"}')
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).resolve()),
                "--version",
                version,
                "--worker",
            ],
            cwd=folder,
            timeout=120,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            raise RuntimeError(result.stderr)
        out.parent.mkdir(parents=True, exist_ok=True)
        with (folder / "chronotrust.db").open("rb") as src, out.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        return json.loads(result.stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", choices=VERSIONS, default="final")
    parser.add_argument("--out", type=Path, default=Path("replay/chronotrust.db"))
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        _worker(args.version)
    else:
        print(json.dumps(replay(args.version, args.out), indent=2))
