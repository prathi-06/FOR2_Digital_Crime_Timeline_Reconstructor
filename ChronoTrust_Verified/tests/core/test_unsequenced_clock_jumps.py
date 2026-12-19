"""Regression tests: clock jumps in a source with NO trusted sequence.

Without a trusted sequence an unanchored event cannot be assigned to a clock period.
Two substantial, mutually incompatible anchor groups must therefore keep every candidate
correction (interval = union) and withhold point estimates, instead of applying one
majority offset to every event. Truth lives only in these tests, never in the engine.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ingest.live_import import build_and_run_live_investigation

ROOT = Path(__file__).resolve().parents[2]
FMT = "%Y-%m-%d %H:%M:%S"
T0 = datetime(2026, 3, 14, 9, 0, 0, tzinfo=timezone.utc)


def _run(tmp_path: Path, plan: list[tuple[int, float, bool]]):
    """plan: (true_offset_seconds_from_T0, skew_s, has_anchor). local = true - skew."""
    rows = []
    for i, (t, skew, has_anchor) in enumerate(plan):
        true = T0 + timedelta(seconds=t)
        local = true - timedelta(seconds=skew)
        ack = true.strftime("%Y-%m-%dT%H:%M:%SZ") if has_anchor else ""
        rows.append(f"{local.strftime(FMT)},{ack},m{i}")
    csv = ("ts,ack,msg\n" + "\n".join(rows) + "\n").encode()
    res = build_and_run_live_investigation(
        tmp_path / "up", "jumps",
        [(csv, {
            "original_filename": "h.csv", "source_id": "h", "tz": "UTC",
            "timestamp_field": "ts", "timestamp_formats": [FMT], "message_field": "msg",
            "sequence_field": None, "sequence_trusted": False,
            "eligible_anchor_fields": ["ack"],
        })],
        {"approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}}},
        schema_path=ROOT / "schema.sql",
    )
    conn = sqlite3.connect(res["db_path"])
    conn.row_factory = sqlite3.Row
    events = {r["message"]: dict(r) for r in conn.execute("SELECT * FROM events")}
    state = conn.execute("SELECT clock_state FROM sources WHERE source_id = 'h'").fetchone()[0]
    segs = [dict(r) for r in conn.execute("SELECT * FROM clock_segments WHERE source_id = 'h'")]
    conn.close()
    return events, state, segs


def _contains(ev: dict, plan_row: tuple[int, float, bool]) -> bool:
    true = T0 + timedelta(seconds=plan_row[0])
    lo = datetime.fromisoformat(ev["earliest_utc"])
    hi = datetime.fromisoformat(ev["latest_utc"])
    return lo <= true <= hi + timedelta(seconds=1)


def _jump_plan(n_a=4, n_b=4, skew=120.0):
    plan = []
    for k in range(n_a):                      # period 1, local clock behind by +skew
        plan.append((60 * k, skew, k < n_a and k % 2 == 0))
    for k in range(n_b):                      # period 2, local clock ahead
        plan.append((1000 + 60 * k, -skew, k % 2 == 0))
    return plan


def test_hidden_jump_keeps_union_interval_and_withholds_point_estimates(tmp_path: Path):
    plan = _jump_plan(n_a=8, n_b=8)
    events, state, segs = _run(tmp_path, plan)
    assert state == "unknown_clock_state"           # period membership is unknowable
    assert len(segs) == 3 and all(s["boundary_uncertain"] == 1 for s in segs)
    for i, row in enumerate(plan):
        ev = events[f"m{i}"]
        if row[2]:                                  # own anchor: that event's time is known
            assert ev["clock_status"] == "anchor_verified"
            assert abs((datetime.fromisoformat(ev["best_utc"]) - (T0 + timedelta(seconds=row[0]))).total_seconds()) <= 1
        else:                                       # no anchor: union interval, no point estimate
            assert ev["clock_status"] == "unknown_clock_period"
            assert ev["best_utc"] is None
            assert _contains(ev, row), f"union interval must contain true time for m{i}"


def test_isolated_outlier_anchor_does_not_form_a_group(tmp_path: Path):
    plan = [(60 * k, 45.0, True) for k in range(6)] + [(400, 45.0 + 700.0, True)] + [(500 + 30 * k, 45.0, False) for k in range(6)]
    events, state, segs = _run(tmp_path, plan)
    assert state == "single_offset"
    assert [s["method"] for s in segs] == ["global_offset"]
    assert events["m6"]["clock_status"] == "conflicting" and events["m6"]["earliest_utc"] is None
    for i in (0, 1, 7, 8, 12):
        assert events[f"m{i}"]["best_utc"] is not None and _contains(events[f"m{i}"], plan[i])


def test_conflicting_anchor_pairs_never_become_a_segmented_source(tmp_path: Path):
    plan = [(0, 0.0, True), (60, 0.0, True), (120, 3600.0, True), (180, 3600.0, True), (240, 0.0, False)]
    events, state, segs = _run(tmp_path, plan)
    assert state == "unknown_clock_state"
    assert all(s["start_seq"] is None and s["end_seq"] is None for s in segs)   # no period boundaries claimed
    assert events["m4"]["best_utc"] is None and events["m4"]["clock_status"] == "unknown_clock_period"


def test_single_anchor_second_period_is_still_treated_as_outlier(tmp_path: Path):
    """Documented limit: one anchor cannot be told apart from a bad anchor."""
    plan = [(60 * k, 90.0, True) for k in range(5)] + [(700, -90.0, True)] + [(800 + 30 * k, -90.0, False) for k in range(4)]
    events, state, _ = _run(tmp_path, plan)
    assert state == "single_offset"
    assert events["m5"]["clock_status"] == "conflicting"
    # Unanchored events of the real second period get the majority offset (known residual risk).
    assert not _contains(events["m6"], plan[6])


def test_continuous_drift_fails_safe(tmp_path: Path):
    plan = [(100 * k, 10.0 * k, True) for k in range(10)] + [(1200, 50.0, False)]
    events, state, segs = _run(tmp_path, plan)
    assert state == "unknown_clock_state" and segs == []
    assert all(e["clock_status"] == "conflicting" and e["earliest_utc"] is None for e in events.values())


def test_stable_single_offset_source_is_unchanged(tmp_path: Path):
    plan = [(60 * k, 45.0 + (k % 3) - 1, True) for k in range(6)] + [(500 + 30 * k, 45.0, False) for k in range(5)]
    events, state, segs = _run(tmp_path, plan)
    assert state == "single_offset" and [s["method"] for s in segs] == ["global_offset"]
    assert all(e["best_utc"] is not None and e["clock_status"] in ("anchor_verified", "single_source") for e in events.values())
