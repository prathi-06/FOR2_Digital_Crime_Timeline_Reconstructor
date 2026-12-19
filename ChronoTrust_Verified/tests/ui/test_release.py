import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from eval.evaluate import _sample_eligible_pairs, evaluate
from eval.records import read_db
from ingest.live_import import (
    build_and_run_live_investigation,
    validate_and_preview_upload,
)
from ingest.parser import _interval_from_utc
from verification.holdout import trial
from verification.oracle import check, compare
from verification.probes import challenges, randomized, sampling, shifts
from verification.public import audit


def test_interval_graph_and_bounds():
    assert randomized(32)["unknown_bounds"] > 0


def test_contradiction_barriers_and_witness():
    x = challenges()
    assert not x["bound_through_conflict"] and not x["skipped_witness_loses_edge"]


def test_unbalanced_and_moderate_steps():
    for x in shifts():
        assert x["correct"] and x["contained"] == x["total"]


def test_sampler():
    x = sampling()
    assert x["reported_population"] == 5895 and abs(x["average_B"] - x["target_B"]) < 1
    times = {"a": (1, 1), "b": (1, 2), "c": (3, 2), "d": (3, 2)}
    rows, pop, n = _sample_eligible_pairs({"x": list(times)}, times, 100, 3)
    assert pop == n == 2 and rows[0][1] == [("a", "c"), ("a", "d")]
    assert (
        rows == _sample_eligible_pairs({"x": list(reversed(times))}, times, 100, 3)[0]
    )


def test_public_integrity():
    result = audit()
    assert sum(s["unresolved"] for s in result["sources"]) == 8118


@pytest.mark.parametrize("n", [100, 500, 1000])
def test_exhaustive(n):
    base = Path("datasets/synthetic/scale_" + str(n))
    db = base / "chronotrust.db"
    truth = json.loads((base / "ground_truth.json").read_bytes())
    score = evaluate(read_db(db), truth)
    assert score["evaluation_mode"] == "exact"
    compare(check(db, truth), score)


def test_holdout(tmp_path):
    result = trial(tmp_path, 35573, "supported", True)
    assert result["comparable_segments"] == 3
    assert result["matched_flags"] == 1 and result["incorrect_pairs"] == 0


@pytest.mark.parametrize(
    ("name", "payload"),
    [
        ("t.csv", b"a,a\n1,2"),
        ("t.csv", b"a,b\n1,2,3"),
        ("t.csv", b'a,b\n1,"two'),
        ("t.jsonl", b'{"x":1,"x":2}'),
        ("t.json", b"[{}]"),
        ("t.json", b'[{"x":NaN}]'),
    ],
)
def test_bad_upload(name, payload):
    with pytest.raises(ValueError):
        validate_and_preview_upload(name, payload)


def cfg(name):
    return dict(
        original_filename=name,
        timestamp_field="ts",
        timestamp_formats=["%Y-%m-%dT%H:%M:%SZ"],
        message_field="msg",
        reference_clock=True,
    )


def test_collision_bom_and_z(tmp_path):
    names = ["A.csv", "3_a.csv", "a.csv", "A.csv"]
    files = [
        (("\ufeffts,msg\n2028-01-01T00:00:00Z," + str(i)).encode(), cfg(name))
        for i, name in enumerate(names)
    ]
    inv = build_and_run_live_investigation(tmp_path, "run", files, {})
    db = read_db(inv["db_path"])
    assert len({s["sha256"] for s in db.sources.values()}) == 4
    assert {e["message"] for e in db.events.values()} == set("0123")
    assert all(e["best_utc"] == "2028-01-01T00:00:00+00:00" for e in db.events.values())


def test_bad_sequence(tmp_path):
    x = dict(cfg("f.csv"), sequence_trusted=True, sequence_field="id")
    with pytest.raises(ValueError, match="Duplicate trusted"):
        build_and_run_live_investigation(
            tmp_path, "run", [(b"id,ts,msg\n2,,a\n2,,b", x)], {}
        )


def test_timezone_conflict_cannot_vote(tmp_path):
    x = dict(
        cfg("f.csv"),
        timestamp_formats=["%Y-%m-%dT%H:%M:%S%z"],
        tz="UTC",
        reference_clock=False,
        eligible_anchor_fields=["ack"],
    )
    raw = b"ts,msg,ack\n2028-01-01T00:00:00Z,A,2028-01-01T00:00:01Z\n2028-01-01T00:00:01Z,B,2028-01-01T00:00:02Z\n2028-01-01T01:00:02+0100,C,2028-01-01T00:00:03Z"
    inv = build_and_run_live_investigation(
        tmp_path, "run", [(raw, x)], {"approved_fields": {"ack": {}}}
    )
    db = read_db(inv["db_path"])
    assert sum(a["validated"] for a in db.anchors) == 2
    e = next(e for e in db.events.values() if e["message"] == "C")
    assert e["clock_status"] == "conflicting" and not db.spans(e["event_id"])


@pytest.mark.parametrize("mode", ["round", "ceil"])
def test_boundary_rounding(mode):
    point = datetime(2026, 1, 1, tzinfo=UTC)
    for g in (1, 0.001, 0.000001):
        lo, hi = _interval_from_utc(point, g, mode)
        assert lo <= point < hi and (hi - lo).total_seconds() == g


def test_demo_instructions(tmp_path):
    from export.timesketch import rows

    files = []
    for path in Path("samples/live").glob("*"):
        options = dict(
            cfg(path.name),
            timestamp_field="time",
            reference_clock=path.name == "reader.csv",
        )
        if path.name == "reader.csv":
            options.update(sequence_trusted=True, sequence_field="seq")
        files.append((path.read_bytes(), options))
    inv = build_and_run_live_investigation(tmp_path, "demo", files, {})
    db = read_db(inv["db_path"])
    assert len(db.events) == 6 and len(db.sources) == 3
    assert [r["flag_type"] for r in db.flags] == ["sequence_inversion"]
    assert len(list(rows(db, db.events))) == 2


def test_overlap_blocking_and_transitive_request_bounds():
    from verification.probes import engine, stamp

    # Two incoming requests and one unknown response. Merely sharing
    # a session with a later unrelated event must never supply an upper bound.
    x = {0: [(0, 1)], 1: [(2, 3), (4, 6)], 2: [], 3: [(10, 11)]}
    roles = {0: ("a", "request"), 1: ("a", "request"), 2: ("a", "response")}
    assert engine(x, [3, 1, 0, 2], roles=roles)[1] == {}
    assert engine(x, [3, 1, 0, 2], True, roles=roles)[1] == {2: (stamp(2), stamp(11))}
