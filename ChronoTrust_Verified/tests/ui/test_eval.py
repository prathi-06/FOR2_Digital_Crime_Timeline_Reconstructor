import json
from pathlib import Path

import pytest

from eval.baselines import directions, offsets, partial_order, sort_values
from eval.evaluate import evaluate
from eval.metrics import anomalies, ordering, skew_error
from eval.records import Snapshot, read_db

HOME = Path(__file__).resolve().parents[2] / "fixtures"


@pytest.fixture
def db():
    return read_db(HOME / "sample.db")


@pytest.fixture
def truth():
    return json.loads((HOME / "sample_ground_truth.json").read_text())


def test_medians_per_source(db):
    assert offsets(db)["R-identity"] == -30  # rejected anchor ignored
    assert offsets(db)["R-endpoint"] == 120
    assert offsets(db)["C-endpoint"] == 30
    db.anchors = [a for a in db.anchors if a["event_id"] != "R-E06"]
    assert offsets(db)["R-endpoint"] == 60
    assert sort_values(db, "global_skew", {}) == {}
    db.anchors = [dict(event_id="R-E01", validated=1, skew_s=-8.5)]
    assert offsets(db) == {"R-endpoint": -8.5}


def test_baseline_missing_and_unsupported(db):
    db.events["R-E02"]["raw_timestamp"] = "10/12/2026 02:46:24 PM"
    assert sort_values(db, "naive_raw_sort", {})["R-E02"] == "10/12/2026 02:46:24 PM"
    db.events["R-E02"]["raw_timestamp"] = "01/04/26 16:00"
    db.events["R-E02"]["local_time_naive"] = None
    assert "R-E02" not in sort_values(db, "naive_raw_sort", {})
    assert "R-I06" not in sort_values(db, "utc_flat_sort", {})
    assert "R-I04" in sort_values(db, "utc_flat_sort", {})


def test_exact_denominators(db, truth):
    result = evaluate(db, truth)
    assert len(result["methods"]) == 4
    for m in result["methods"]:
        assert m["eligible_pairs"] == 2 * 24 * 23 // 2
        assert m["ordering_precision"] * m["ordering_coverage"] == pytest.approx(
            m["pairwise_order_accuracy"]
        )
        assert m["events_per_second"] == 48 / m["evaluation_s"]
    assert all(m["anomaly_precision"] is None for m in result["methods"][:-1])
    assert not result["pipeline_runs"]
    with pytest.raises(ValueError):
        partial_order(db, ["R-G01", "C-G01"])


def test_ordering_metrics():
    t = {"a": (1, 1), "b": (2, 2), "c": (3, 3), "d": (3, 4), "e": (4, 4)}
    m = ordering(
        [("a", "b", -1), ("a", "c", 0), ("b", "c", 1), ("c", "d", 1), ("d", "e", 1)], t
    )
    assert m["eligible_pairs"] == 3 and m["correct_pairs"] == 1
    assert (
        m["ordering_precision"] == 0.5
        and m["ordering_coverage"] == 2 / 3
        and m["pairwise_order_accuracy"] == 1 / 3
    )
    assert ordering([("a", "c", 0)], t)["ordering_precision"] is None
    assert ordering([], t)["ordering_coverage"] is None


def mini(intervals=(), edges=(), flags=()):
    data = dict(
        sources=[dict(source_id="s", case_id="one")],
        events=[
            dict(event_id=i, source_id="s", best_utc=f"2026-01-01T00:00:0{n}+00:00")
            for n, i in enumerate("abc")
        ],
        edges=[dict(src_event=a, dst_event=b, edge_type=k) for a, b, k in edges],
        event_intervals=[
            dict(
                event_id=i,
                candidate_id=str(n),
                stage="final",
                earliest_utc=f"2026-01-01T00:00:0{x}+00:00",
                latest_utc=f"2026-01-01T00:00:0{y}+00:00",
            )
            for n, (i, x, y) in enumerate(intervals)
        ],
        flags=flags,
    )
    db = Snapshot(data)
    return {
        (a, b) if d < 0 else (b, a)
        for a, b, d in directions(db, "chronotrust", [list("abc")], {})
        if d
    }


def test_no_best_sort_and_no_association():
    assert not mini(edges=[("a", "b", "association")])
    assert not mini([("a", 1, 3), ("b", 2, 4)])


def test_disjoint_and_touching():
    assert mini([("a", 1, 2), ("a", 5, 6), ("b", 3, 4), ("c", 6, 7)]) == {
        ("a", "c"),
        ("b", "c"),
    }


def test_order_paths_and_conflicts():
    edges = [("a", "b", "order"), ("b", "c", "order")]
    assert mini(edges=edges) == {("a", "b"), ("b", "c"), ("a", "c")}
    assert not mini(edges=edges + [("c", "a", "order")])
    assert not mini([("c", 1, 2), ("a", 4, 5)], edges)
    assert mini(
        edges=edges,
        flags=[dict(flag_type="sequence_inversion", event_ids_json='["a","b"]')],
    ) == {("b", "c")}
    assert not mini(
        edges=edges,
        flags=[dict(flag_type="impossible_order", event_ids_json='["a","b"]')],
    )


def test_anomalies(db, truth):
    for f in truth["planted_flags"]:
        f["event_ids"].reverse()
    db.flags.append(db.flags[0].copy())
    db.flags.append(dict(flag_type="sequence_inversion", event_ids_json='["C-G01"]'))
    result = anomalies(db, truth)
    assert (
        result["anomaly_precision"] == 0.75
        and result["anomaly_recall"] == 1
        and result["clean_case_false_flags"] == 1
    )
    truth["planted_flags"][0]["event_ids"].append("R-E05")
    assert anomalies(db, truth)["matched_flags"] == 2


def test_validation_rejects_mismatch(db, truth):
    truth["events"].pop()
    with pytest.raises(ValueError, match="match exactly"):
        evaluate(db, truth)


def test_segment_boundaries(db, truth):
    assert skew_error(db, truth, "global_skew", offsets(db))[
        "skew_error_s"
    ] == pytest.approx(120 / 9)
    db.segments[0]["start_seq"] = 999
    assert skew_error(db, truth, "chronotrust", {})["comparable_segments"] == 8


def test_pipeline_separate(db, truth):
    db.runs = [dict(run_id="test", event_count=50, elapsed_s=2)]
    assert evaluate(db, truth)["pipeline_runs"][0]["events_per_second"] == 25


@pytest.mark.parametrize(
    "method", ["naive_raw_sort", "utc_flat_sort", "global_skew", "chronotrust"]
)
def test_no_mixed_groups(db, method):
    with pytest.raises(ValueError, match="Mixed case"):
        list(directions(db, method, [["C-A01", "R-G01"]], {}))
