"""Independent checks against an external v1 dataset. No backend source imports.

Set CHRONOTRUST_DB and optionally CHRONOTRUST_TRUTH or merge at repository root.
The oracle uses exhaustive interval comparisons and a set-based Warshall closure,
independent of the evaluator's time-cut graph and NetworkX traversal.
"""

import hashlib
import json
import os
import sqlite3
from collections import defaultdict
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta
from itertools import combinations, permutations
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from eval.baselines import directions, offsets
from eval.evaluate import evaluate
from eval.records import read_db
from export.timesketch import rows

ROOT = Path(__file__).resolve().parents[2]
PATH = Path(os.environ.get("CHRONOTRUST_DB", ROOT / "data/chronotrust.db")).resolve()
TRUTH = Path(os.environ.get("CHRONOTRUST_TRUTH", PATH.with_name("ground_truth.json")))
pytestmark = pytest.mark.skipif(
    not PATH.is_file() or not TRUTH.is_file(),
    reason="External database and truth required",
)


@pytest.fixture(scope="module")
def snapshot():
    with closing(sqlite3.connect(PATH.as_uri() + "?mode=ro", uri=True)) as d:
        d.row_factory = sqlite3.Row
        assert d.execute("pragma integrity_check").fetchone()[0] == "ok"
        with closing(sqlite3.connect(":memory:")) as expected:
            expected.executescript((ROOT / "fixtures/schema.sql").read_text())
            tables = {
                r[0]
                for r in expected.execute(
                    "select name from sqlite_master where type='table'"
                )
            }
            assert {
                r[0]
                for r in d.execute("select name from sqlite_master where type='table'")
            } == tables
            for t in tables:
                assert [tuple(r) for r in d.execute(f"pragma table_info({t})")] == list(
                    expected.execute(f"pragma table_info({t})")
                )
        data = {t: [dict(r) for r in d.execute("select * from " + t)] for t in tables}
    key = json.loads(TRUTH.read_text(encoding="utf-8-sig"))
    db = read_db(PATH)
    return data, key, db, evaluate(db, key)


def test_backend_source_references(snapshot):
    data, _, db, _ = snapshot
    root = PATH.parent / "cases"
    if not root.is_dir():
        pytest.skip("No original evidence folder supplied")
    for s in data["sources"]:
        path = (root / s["file_name"]).resolve()
        assert path.is_relative_to(root.resolve())
        payload = path.read_bytes()
        assert hashlib.sha256(payload).hexdigest() == s["sha256"]
        for row in data["events"]:
            if row["source_id"] != s["source_id"]:
                continue
            assert s["file_name"] == row["file_name"]
            index = row["line_no"] - 1
            assert index >= 0
            if path.suffix == ".json":
                assert json.loads(row["raw_text"]) == json.loads(payload)[index]
            else:
                assert row["raw_text"] == payload.decode().splitlines()[index]
    for r in data["edges"]:
        assert db.cases[r["src_event"]] == db.cases[r["dst_event"]]


def median_by_source(data):
    samples = defaultdict(list)
    events = {e["event_id"]: e for e in data["events"]}
    for a in data["anchors"]:
        if a["validated"] == 1:
            e = events[a["event_id"]]
            if e["normalized_utc"]:
                assert a["skew_s"] == pytest.approx(
                    (
                        datetime.fromisoformat(a["trusted_utc"])
                        - datetime.fromisoformat(e["normalized_utc"])
                    ).total_seconds()
                )
            if a["skew_s"] is not None:
                samples[e["source_id"]].append(a["skew_s"])
    return {
        s: (sorted(v)[len(v) // 2] + sorted(v)[(len(v) - 1) // 2]) / 2
        for s, v in samples.items()
    }


def closure(ids, links):
    result = {i: set() for i in ids}
    for a, b in links:
        if a in ids and b in ids:
            result[a].add(b)
    for k in sorted(ids):
        for a in ids:
            if k in result[a]:
                result[a].update(result[k])
    return result


def oracle(data):
    events = {e["event_id"]: e for e in data["events"]}
    sources = {s["source_id"]: s for s in data["sources"]}
    cases = defaultdict(set)
    candidates = defaultdict(list)
    for r in data["event_intervals"]:
        if r["stage"] == "final":
            candidates[r["event_id"]].append(
                (
                    datetime.fromisoformat(r["earliest_utc"]),
                    datetime.fromisoformat(r["latest_utc"]),
                )
            )
    medians = median_by_source(data)
    raw, flat, corrected, with_ref = {}, {}, {}, {}
    for i, e in events.items():
        source = sources[e["source_id"]]
        cases[source["case_id"]].add(i)
        if e["raw_timestamp"] and e["local_time_naive"]:
            raw[i] = e["raw_timestamp"]
        if e["normalized_utc"]:
            flat[i] = datetime.fromisoformat(e["normalized_utc"])
            if e["source_id"] in medians:
                corrected[i] = flat[i] + timedelta(seconds=medians[e["source_id"]])
                with_ref[i] = corrected[i]
            elif source["clock_state"] == "reference_clock":
                with_ref[i] = flat[i]
    result = {}
    for name, keys in [
        ("naive_raw_sort", raw),
        ("utc_flat_sort", flat),
        ("global_skew", corrected),
        ("reference_clock_sensitivity", with_ref),
    ]:
        result[name] = {
            (a, b)
            for group in cases.values()
            for a, b in permutations(group, 2)
            if a in keys and b in keys and keys[a] < keys[b]
        }
    unsafe = {i for i, e in events.items() if e["clock_status"] == "conflicting"}
    blocked = set()
    for f in data["flags"]:
        ids = json.loads(f["event_ids_json"])
        if f["flag_type"] in ("order_cycle", "impossible_order"):
            unsafe.update(ids)
        if f["flag_type"] in ("sequence_inversion", "timezone_mismatch"):
            blocked.update(permutations(ids, 2))
    order = {
        (e["src_event"], e["dst_event"])
        for e in data["edges"]
        if e["edge_type"] == "order"
    } - blocked
    result["chronotrust"] = set()
    for group in cases.values():
        ids = group - unsafe
        implied = {
            (a, b)
            for a, b in permutations(ids, 2)
            if candidates[a]
            and candidates[b]
            and all(
                end <= start for _, end in candidates[a] for start, _ in candidates[b]
            )
        }
        paths = closure(ids, order | implied)
        ids = ids - {a for a in ids if a in paths[a]}
        paths = closure(ids, order | implied)
        result["chronotrust"].update({(a, b) for a in ids for b in paths[a]} - blocked)
    return result, cases, candidates


def test_all_pair_directions_and_denominators(snapshot):
    data, key, db, results = snapshot
    expected, cases, candidates = oracle(data)
    times = {
        e["event_id"]: datetime.fromisoformat(e["true_utc"]) for e in key["events"]
    }
    rank = {e["event_id"]: e["true_rank"] for e in key["events"]}
    actual = {row["method"]: row for row in results["methods"]}
    if results["reference_clock_sensitivity"]:
        actual["reference_clock_sensitivity"] = results["reference_clock_sensitivity"]
    for method, row in actual.items():
        if method != "reference_clock_sensitivity":
            predicted = {
                (a, b) if d < 0 else (b, a)
                for a, b, d in directions(
                    db, method, [sorted(ids) for ids in cases.values()], offsets(db)
                )
                if d
            }
            assert predicted == expected[method]
        totals = [0, 0, 0]
        for c, ids in cases.items():
            truth = {
                (a, b) if rank[a] < rank[b] else (b, a)
                for a, b in combinations(ids, 2)
                if times[a] != times[b] and rank[a] != rank[b]
            }
            assert all(times[a] < times[b] for a, b in truth)
            assertions = expected[method] & (truth | {(b, a) for a, b in truth})
            counts = [len(truth), len(assertions), len(assertions & truth)]
            if method != "reference_clock_sensitivity":
                detail = next(
                    r
                    for r in results["by_case"]
                    if r["case_id"] == c and r["method"] == method
                )
                assert [
                    detail[k]
                    for k in ("eligible_pairs", "asserted_pairs", "correct_pairs")
                ] == counts
            totals = [a + b for a, b in zip(totals, counts, strict=True)]
        n, a, h = totals
        assert (row["eligible_pairs"], row["asserted_pairs"], row["correct_pairs"]) == (
            n,
            a,
            h,
        )
        assert row["pairwise_order_accuracy"] == (h / n if n else None)
        assert row["ordering_precision"] == (h / a if a else None)
        assert row["ordering_coverage"] == (a / n if n else None)
    outside = {
        i
        for i, v in candidates.items()
        if v and not any(a <= times[i] < b for a, b in v)
    }
    assert outside == set(results["interval_audit"]["outside"])


def test_skew_and_detection(snapshot):
    data, key, db, results = snapshot
    medians = median_by_source(data)
    assert offsets(db) == medians
    signatures = lambda rows: {(r[0], tuple(sorted(set(r[1])))) for r in rows}
    planted = signatures(
        [(f["flag_type"], f["event_ids"]) for f in key["planted_flags"]]
    )
    found = signatures(
        [(f["flag_type"], json.loads(f["event_ids_json"])) for f in data["flags"]]
    )
    correct = len(found & planted)
    proposed = next(r for r in results["methods"] if r["method"] == "chronotrust")
    assert proposed["anomaly_precision"] == (correct / len(found) if found else None)
    assert proposed["anomaly_recall"] == (correct / len(planted) if planted else None)
    clean = set(key["clean_case_event_ids"])
    assert proposed["clean_case_false_flags"] == (
        sum(not clean.isdisjoint(ids) for _, ids in found) if clean else None
    )

    def bounds(t):
        return t["source_id"], t["start_seq"], t["end_seq"]

    predicted = {bounds(s): s["offset_s"] for s in data["clock_segments"]}
    errors = {"global_skew": {}, "chronotrust": {}}
    for t in key["segments"]:
        for m, value in [
            ("global_skew", medians.get(t["source_id"])),
            ("chronotrust", predicted.get(bounds(t))),
        ]:
            if value is not None:
                errors[m][bounds(t)] = abs(t["true_offset_s"] - value)
    common = set(errors["global_skew"]) & set(errors["chronotrust"])
    assert len(common) == results["shared_skew"]["segment_count"]
    for m, values in errors.items():
        record = next(r for r in results["methods"] if r["method"] == m)
        assert record["comparable_segments"] == len(values)
        assert record["skew_error_s"] == (
            sum(values.values()) / len(values) if values else None
        )
        assert results["shared_skew"][m + "_error_s"] == (
            sum(values[k] for k in common) / len(common) if common else None
        )


def test_no_answer_key_dependency(snapshot):
    _, truth, db, original = snapshot
    db = deepcopy(db)
    key = {**truth, "events": [dict(e) for e in truth["events"]]}
    for e in key["events"]:
        e["true_rank"] += 100
    key["planted_flags"] = []
    key["segments"] = []
    for e in db.events.values():
        e["best_utc"] = None
    db.edges = [e for e in db.edges if e["edge_type"] == "order"]
    modified = evaluate(db, key)
    assert modified["by_case"] == original["by_case"]


def test_streamlit_backend(snapshot, monkeypatch):
    _, _, db, _ = snapshot
    monkeypatch.setenv("CHRONOTRUST_DB", str(PATH))
    app = AppTest.from_file(str(ROOT / "app.py"), default_timeout=20).run()
    assert not app.exception
    for c in sorted(set(db.cases.values())):
        next(w for w in app.selectbox if w.label == "Case").select(c).run()
        assert not app.exception
        ids = [i for i in db.events if db.cases[i] == c]
        assert set(next(w for w in app.selectbox if w.label == "Event ID").options) == {
            f"{i}   ·   {db.events[i]['message']}" for i in ids
        }
        for row in rows(db, ids):
            assert row["clock_status"] != "conflicting"
            assert any(
                lo <= datetime.fromisoformat(row["datetime"]) < hi
                for lo, hi, _, _ in db.spans(row["event_id"])
            )


def test_reconstruction_without_answer_key(tmp_path, snapshot):
    """Only in a merged checkout. Core writes solely to a fresh temporary database."""
    import shutil
    import subprocess
    import sys
    from collections import Counter

    if not (ROOT / "trust/engine.py").is_file() or PATH.parent != ROOT / "data":
        pytest.skip(
            "Requires the merged backend checkout and its default data directory"
        )
    data, _, _, _ = snapshot
    shutil.copytree(ROOT / "data/cases", tmp_path / "cases")
    shutil.copyfile(
        ROOT / "data/source_profiles.yaml", tmp_path / "source_profiles.yaml"
    )
    script = """
import sys
from pathlib import Path

def guard(name,args):
    if name=='open' and 'ground_truth' in str(args[0]).lower():
        raise AssertionError('Unexpected answer-key access')
sys.addaudithook(guard)
root=Path(sys.argv[1])
sys.path.insert(0,str(root))
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning
config,items=ingest_dataset('source_profiles.yaml','cases','replay.db',root/'schema.sql')
run_forensic_reasoning('replay.db',config,items)
"""
    subprocess.run(
        [sys.executable, "-B", "-c", script, str(ROOT)],
        check=True,
        cwd=tmp_path,
        timeout=90,
    )
    with closing(sqlite3.connect(tmp_path / "replay.db")) as replay:
        for table, records in data.items():
            if table == "run_metrics":
                continue
            assert Counter(replay.execute(f"select * from {table}")) == Counter(
                tuple(r.values()) for r in records
            ), table
