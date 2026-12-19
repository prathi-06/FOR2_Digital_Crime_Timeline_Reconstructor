"""Capture the profiler's temporary single-case dataset without overwriting supplied data."""

import json
from unittest.mock import patch

from eval import scale_profile
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning

try:
    from .oracle import check, compare
    from .rebuild import rebuild
except ImportError:
    from oracle import check, compare
    from rebuild import rebuild


class Finished(Exception):
    pass


def intercept(base, **options):
    if options["label"] != "single_case_1500":
        return
    db = base / "chronotrust.db"
    cfg, items = ingest_dataset(
        base / "source_profiles.yaml", base / "cases", db, "schema.sql"
    )
    run_forensic_reasoning(db, cfg, items)
    result = rebuild(base, base / "other.db")
    oracle = check(db, json.loads((base / "ground_truth.json").read_bytes()))
    compare(oracle, result["exact"])
    result["oracle"] = oracle
    print(json.dumps(result, indent=2))
    raise Finished


if __name__ == "__main__":
    with patch.object(scale_profile, "profile_dataset", side_effect=intercept):
        try:
            scale_profile.main()
        except Finished:
            pass
