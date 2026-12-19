"""Tests for M3 (anchors, segments) and M4 (partial-order, cycles, bounding)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import networkx as nx
import yaml

from gen.generator import generate_dataset
from ingest.pipeline import ingest_dataset
from trust.engine import run_forensic_reasoning
from trust.ordering import _all_candidates_before


def _run_temp_pipeline(tmp_path: Path) -> tuple[Path, dict]:
    data_dir = tmp_path / "data"
    generate_dataset(data_dir=data_dir, seed=42)
    db_path = data_dir / "chronotrust.db"
    config, ingested = ingest_dataset(
        profiles_path=data_dir / "source_profiles.yaml",
        cases_root=data_dir / "cases",
        db_path=db_path,
        schema_path="schema.sql",
    )
    run_forensic_reasoning(db_path=db_path, config=config, ingested_records=ingested)
    gt = json.loads((data_dir / "ground_truth.json").read_text(encoding="utf-8"))
    return db_path, gt


def test_half_open_intervals_and_overlap():
    t0 = datetime(2026, 6, 15, 10, 0, 0, tzinfo=timezone.utc)
    t1 = datetime(2026, 6, 15, 10, 0, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 6, 15, 10, 0, 2, tzinfo=timezone.utc)
    t3 = datetime(2026, 6, 15, 10, 1, 0, tzinfo=timezone.utc)

    # Adjacent half-open [t0, t1) and [t1, t2): A is wholly before B
    assert _all_candidates_before([(t0, t1)], [(t1, t2)]) is True
    # Overlapping [t0, t3) and [t0, t3): neither is wholly before
    assert _all_candidates_before([(t0, t3)], [(t0, t3)]) is False
    # Multi-candidate disjoint: all candidates of A must precede all candidates of B
    assert _all_candidates_before([(t0, t1), (t2, t3)], [(t1, t2)]) is False
    assert _all_candidates_before([(t0, t1)], [(t1, t2), (t2, t3)]) is True


def test_anchor_validation_policy_and_status(tmp_path: Path):
    db_path, _ = _run_temp_pipeline(tmp_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        # Unapproved field 'untrusted_hint_utc' must remain validated = 0
        unapproved = conn.execute(
            "SELECT validated, field_used FROM anchors WHERE event_id = 'ev_off_win_007'"
        ).fetchall()
        assert len(unapproved) == 1
        assert unapproved[0]["validated"] == 0
        assert unapproved[0]["field_used"] == "untrusted_hint_utc"

        # Approved field & correspondence on ev_off_win_003 must be validated = 1
        corr = conn.execute(
            "SELECT validated, field_used FROM anchors WHERE event_id = 'ev_off_win_003' ORDER BY field_used"
        ).fetchall()
        assert len(corr) == 2
        assert all(r["validated"] == 1 for r in corr)

        # anchor_verified applies to validated inlier anchors, not non-anchor events in the same segment
        ev2 = conn.execute("SELECT clock_status FROM events WHERE event_id = 'ev_off_win_002'").fetchone()
        ev1 = conn.execute("SELECT clock_status FROM events WHERE event_id = 'ev_off_win_001'").fetchone()
        assert ev1["clock_status"] == "anchor_verified"
        assert ev2["clock_status"] == "single_source"

        # Insufficient anchors source stays unknown_clock_state / unknown_clock_period
        insuff_src = conn.execute("SELECT clock_state FROM sources WHERE source_id = 'src_con_insuff'").fetchone()
        assert insuff_src["clock_state"] == "unknown_clock_state"
        insuff_evs = conn.execute(
            "SELECT earliest_utc, latest_utc, best_utc, time_basis, clock_status FROM events WHERE source_id = 'src_con_insuff'"
        ).fetchall()
        assert all(
            r["earliest_utc"] is None and r["time_basis"] == "unknown" and r["clock_status"] == "unknown_clock_period"
            for r in insuff_evs
        )
    finally:
        conn.close()


def test_global_and_segmented_clock_corrections(tmp_path: Path):
    db_path, _ = _run_temp_pipeline(tmp_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        # Untrusted sequence source gets single_offset / global_offset
        ut_src = conn.execute("SELECT clock_state FROM sources WHERE source_id = 'src_ut_proxy'").fetchone()
        assert ut_src["clock_state"] == "single_offset"
        ut_seg = conn.execute("SELECT * FROM clock_segments WHERE source_id = 'src_ut_proxy'").fetchone()
        assert ut_seg["method"] == "global_offset"
        assert ut_seg["start_seq"] is None and ut_seg["end_seq"] is None
        assert abs(ut_seg["offset_s"] - (-600.0)) < 2.0

        # Segmented source with explicit EventID 4616 time change
        off_segs = conn.execute(
            "SELECT * FROM clock_segments WHERE source_id = 'src_off_win' ORDER BY start_seq"
        ).fetchall()
        assert len(off_segs) == 2
        assert off_segs[0]["method"] == "time_change_event"
        assert off_segs[0]["boundary_uncertain"] == 0
        assert abs(off_segs[0]["offset_s"] - (-10812.0)) < 3.0
        assert abs(off_segs[1]["offset_s"] - 30.0) < 3.0

        # Uncertain anchor-shift boundary keeps both candidate intervals separately and best_utc = NULL
        con_segs = conn.execute(
            "SELECT * FROM clock_segments WHERE source_id = 'src_con_win' ORDER BY start_seq"
        ).fetchall()
        assert len(con_segs) == 2
        assert all(s["method"] == "anchor_change" and s["boundary_uncertain"] == 1 for s in con_segs)

        ev4 = conn.execute(
            "SELECT best_utc, clock_status, time_basis FROM events WHERE event_id = 'ev_con_win_004'"
        ).fetchone()
        assert ev4["best_utc"] is None
        assert ev4["clock_status"] == "unknown_clock_period"
        ev4_cands = conn.execute(
            "SELECT * FROM event_intervals WHERE event_id = 'ev_con_win_004' AND stage = 'final'"
        ).fetchall()
        assert len(ev4_cands) == 2
        assert len({c["segment_id"] for c in ev4_cands}) == 2
    finally:
        conn.close()


def test_untrusted_sequence_conflicting_anchors_never_segments(tmp_path: Path):
    """If a source has no trusted sequence and anchors strongly disagree, it must NOT segment."""
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir(parents=True)
    csv_path = cases_dir / "bad.csv"
    csv_path.write_text(
        "event_id,timestamp,external_ref_utc,message\n"
        "e1,2026-06-18 10:00:00,2026-06-18T10:00:00+00:00,m1\n"
        "e2,2026-06-18 10:01:00,2026-06-18T10:01:00+00:00,m2\n"
        "e3,2026-06-18 11:02:00,2026-06-18T10:02:00+00:00,m3\n"
        "e4,2026-06-18 11:03:00,2026-06-18T10:03:00+00:00,m4\n",
        encoding="utf-8",
    )
    prof_path = tmp_path / "profiles.yaml"
    prof_path.write_text(
        yaml.safe_dump({
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"external_ref_utc": {"delay_min_s": 0.0, "delay_max_s": 0.0}},
            },
            "cases": {
                "case_x": {
                    "sources": [{
                        "source_id": "src_bad",
                        "source_type": "web_proxy",
                        "file_name": "bad.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "timestamp",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "bad",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["external_ref_utc"],
                        "message_field": "message",
                    }]
                }
            },
        }),
        encoding="utf-8",
    )
    db_path = tmp_path / "test.db"
    config, ingested = ingest_dataset(prof_path, cases_dir, db_path, schema_path="schema.sql")
    run_forensic_reasoning(db_path, config, ingested)

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        # Policy change (see CHANGELOG): two substantial incompatible anchor groups are kept as
        # candidates instead of discarding the whole source. The source is still never segmented:
        # no period boundaries are claimed and the clock state stays unknown.
        segs = conn.execute("SELECT start_seq, end_seq, boundary_uncertain FROM clock_segments WHERE source_id = 'src_bad'").fetchall()
        assert all(r["start_seq"] is None and r["end_seq"] is None and r["boundary_uncertain"] == 1 for r in segs)
        assert conn.execute("SELECT clock_state FROM sources WHERE source_id = 'src_bad'").fetchone()[0] == "unknown_clock_state"
        rows = conn.execute("SELECT clock_status, best_utc FROM events WHERE source_id = 'src_bad' ORDER BY line_no").fetchall()
        # Each event carries its own independent reference reading, so it keeps that time.
        assert all(r["clock_status"] == "anchor_verified" for r in rows)
        assert [r["best_utc"][:19] for r in rows] == [
            "2026-06-18T10:00:00", "2026-06-18T10:01:00", "2026-06-18T10:02:00", "2026-06-18T10:03:00",
        ]
    finally:
        conn.close()


def test_ordering_cycles_bounding_and_integrity(tmp_path: Path):
    db_path, gt = _run_temp_pipeline(tmp_path)
    true_utc_by_id = {e["event_id"]: datetime.fromisoformat(e["true_utc"]) for e in gt["events"]}
    clean_ids = set(gt["clean_case_event_ids"])

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        # Missing timestamp bounded by trusted sequence predecessors/successors
        bounded = conn.execute(
            "SELECT earliest_utc, latest_utc, time_basis FROM events WHERE event_id = 'ev_con_win_008'"
        ).fetchone()
        assert bounded["time_basis"] == "bounded"
        assert datetime.fromisoformat(bounded["earliest_utc"]) <= true_utc_by_id["ev_con_win_008"]
        assert true_utc_by_id["ev_con_win_008"] < datetime.fromisoformat(bounded["latest_utc"])

        # Minute-granularity same-minute events ordered via trusted sequence
        order_edges = conn.execute("SELECT src_event, dst_event, reason FROM edges WHERE edge_type = 'order'").fetchall()
        G = nx.DiGraph([(e["src_event"], e["dst_event"]) for e in order_edges])
        assert nx.has_path(G, "ev_clean_win_001", "ev_clean_win_002")

        # Persisted order graph is a DAG, zero cross-case edges, and 100% precision on transitive closure
        assert nx.is_directed_acyclic_graph(G)
        ev_case = {
            r["event_id"]: r["case_id"]
            for r in conn.execute("SELECT e.event_id, s.case_id FROM events e JOIN sources s ON e.source_id = s.source_id")
        }
        all_edges = conn.execute("SELECT * FROM edges").fetchall()
        assert all(ev_case[e["src_event"]] == ev_case[e["dst_event"]] for e in all_edges)

        for u in G.nodes():
            for v in nx.descendants(G, u):
                assert true_utc_by_id[u] <= true_utc_by_id[v]

        # Flags match planted flags exactly (all 5 types, 0 clean-case false flags)
        flags = [dict(r) for r in conn.execute("SELECT flag_type, event_ids_json FROM flags").fetchall()]
        actual_flag_set = {(f["flag_type"], tuple(sorted(json.loads(f["event_ids_json"])))) for f in flags}
        planted_flag_set = {(f["flag_type"], tuple(sorted(f["event_ids"]))) for f in gt["planted_flags"]}
        assert actual_flag_set == planted_flag_set

        for f in flags:
            eids = set(json.loads(f["event_ids_json"]))
            assert eids.isdisjoint(clean_ids)

        # Evidence preservation: conflicting events remain in events table with raw_text intact
        assert conn.execute("SELECT COUNT(*) FROM events WHERE clock_status = 'conflicting'").fetchone()[0] >= 5
        assert conn.execute("SELECT COUNT(*) FROM events WHERE raw_text = ''").fetchone()[0] == 0
    finally:
        conn.close()
