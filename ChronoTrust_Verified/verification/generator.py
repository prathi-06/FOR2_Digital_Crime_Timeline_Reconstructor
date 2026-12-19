"""Repeat the author generator, assess seed diversity and trap answer-key reads."""

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

from eval.benchmark import fingerprints
from gen.expanded_generator import generate_expanded_dataset
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning


def digest(base):
    return {
        p.relative_to(base).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in base.rglob("*")
        if p.is_file() and p.suffix != ".db"
    }


def run():
    guard_on = False

    def guard(event, args):
        if guard_on and event == "open" and "ground_truth" in str(args[0]):
            raise AssertionError("Reconstruction opened a label file")

    sys.addaudithook(guard)
    out = {}
    for n in (100, 500, 1000, 5000, 10000):
        base = Path(f"datasets/synthetic/scale_{n}")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            seed = 42
            generate_expanded_dataset(root, n, seed)
            expected = digest(base)
            regenerated = digest(root)
            diff = sorted(
                k
                for k in expected.keys() | regenerated.keys()
                if expected.get(k) != regenerated.get(k)
            )
            print(n, "identity diff", diff[:5], file=sys.stderr)
            variations = {}
            for salt in [509713, 671311, 190901]:
                generate_expanded_dataset(root, n, salt)
                current = digest(root)
                variations[salt] = [
                    k for k, v in current.items() if v != regenerated[k]
                ]
            answer = base / "ground_truth.json"
            source = base / "cases"
            shutil.copytree(source, root / "cases", dirs_exist_ok=True)
            shutil.copyfile(
                base / "source_profiles.yaml", root / "source_profiles.yaml"
            )
            for mode in ("absent", "poison"):
                (root / answer.name).unlink(missing_ok=True)
                if mode == "poison":
                    (root / answer.name).write_bytes(b"NOT VALID JSON")
                guard_on = True
                cfg, events = ingest_dataset(
                    root / "source_profiles.yaml",
                    root / "cases",
                    root / "new.db",
                    "schema.sql",
                )
                run_forensic_reasoning(root / "new.db", cfg, events)
                guard_on = False
                assert fingerprints(root / "new.db") == fingerprints(
                    base / "chronotrust.db"
                )
            out[n] = dict(
                inputs=len(expected),
                seed=seed,
                regenerated_mismatches=diff,
                files_changed_vs_seed_42=variations,
                absent_and_poisoned_rebuilds_equal=True,
            )
    return out


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
