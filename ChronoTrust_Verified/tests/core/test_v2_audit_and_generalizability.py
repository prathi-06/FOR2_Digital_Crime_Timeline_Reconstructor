"""Independent V2 regression, uncertainty propagation, and generalizability tests."""

from __future__ import annotations

import csv
import json
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import networkx as nx
import pytest
import yaml

from gen.generator import generate_dataset
from ingest.parser import read_source_records, sha256_file
from ingest.pipeline import ingest_dataset
from run_pipeline import run_all
from trust.anchors import summarize_anchor_provenance
from trust.engine import run_forensic_reasoning


def _run_custom_case(tmp_path: Path, profiles_dict: dict, files_map: dict[str, str]) -> Path:
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    for rel_name, content in files_map.items():
        fpath = cases_dir / rel_name
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(content.encode("utf-8"))

    prof_path = tmp_path / "profiles.yaml"
    prof_path.write_text(yaml.safe_dump(profiles_dict, sort_keys=False), encoding="utf-8")

    db_path = tmp_path / "v2_test.db"
    cfg, ingested = ingest_dataset(prof_path, cases_dir, db_path, schema_path="schema.sql")
    run_forensic_reasoning(db_path, cfg, ingested)
    return db_path


def test_backward_unlogged_clock_jump_no_false_inversion(tmp_path: Path):
    """Fix 1: Backward unlogged clock jump (0s -> +7200s) must segment cleanly without false sequence_inversion."""
    base = datetime(2025, 10, 10, 12, 0, 0, tzinfo=timezone.utc)
    lines = ["event_id,seq,ts,ack,msg"]
    for s in range(1, 9):
        t_true = base + timedelta(seconds=s * 30)
        off = 0.0 if s <= 3 else 7200.0
        local_dt = t_true - timedelta(seconds=off)
        ack = t_true.strftime("%Y-%m-%dT%H:%M:%S+00:00") if s in (1, 2, 3, 6, 7, 8) else ""
        lines.append(f"bk_{s},{s},{local_dt.strftime('%Y-%m-%d %H:%M:%S')},{ack},msg {s}")

    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}},
            },
            "cases": {
                "case_back": {
                    "sources": [{
                        "source_id": "s_back",
                        "source_type": "windows_event",
                        "file_name": "back.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq",
                        "sequence_trusted": True,
                        "clock_domain": "d_back",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["ack"],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"back.csv": "\n".join(lines)},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        flags = conn.execute("SELECT flag_type FROM flags").fetchall()
        assert flags == []
        segs = conn.execute("SELECT * FROM clock_segments WHERE source_id='s_back' ORDER BY start_seq").fetchall()
        assert len(segs) == 2
        assert abs(segs[0]["offset_s"] - 0.0) <= 1.0
        assert abs(segs[1]["offset_s"] - 7200.0) <= 1.0
        # Gap events 4 and 5 retain both candidates
        assert conn.execute("SELECT COUNT(*) FROM event_intervals WHERE event_id='bk_4' AND stage='final'").fetchone()[0] == 2
    finally:
        conn.close()


def test_genuine_sequence_inversion_inside_corrected_segment_still_flagged(tmp_path: Path):
    """Fix 1: A genuine inversion inside a corrected segment must still flag and set best_utc=NULL."""
    base = datetime(2025, 10, 10, 12, 0, 0, tzinfo=timezone.utc)
    # Offset = -600s, except seq 3 goes backward relative to seq 2
    rows = [
        ("g1", 1, base + timedelta(seconds=60), base + timedelta(seconds=60)),
        ("g2", 2, base + timedelta(seconds=120), base + timedelta(seconds=120)),
        ("g3", 3, base + timedelta(seconds=90), None),  # backward vs seq 2!
        ("g4", 4, base + timedelta(seconds=180), base + timedelta(seconds=180)),
    ]
    lines = ["event_id,seq,ts,ack,msg"]
    for eid, s, t_dev_ref, t_ack in rows:
        local_dt = t_dev_ref + timedelta(seconds=600)
        ack_s = t_ack.strftime("%Y-%m-%dT%H:%M:%S+00:00") if t_ack else ""
        lines.append(f"{eid},{s},{local_dt.strftime('%Y-%m-%d %H:%M:%S')},{ack_s},m {s}")

    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}},
            },
            "cases": {
                "case_ginv": {
                    "sources": [{
                        "source_id": "s_ginv",
                        "source_type": "syslog",
                        "file_name": "ginv.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq",
                        "sequence_trusted": True,
                        "clock_domain": "d_g",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["ack"],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"ginv.csv": "\n".join(lines)},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        fl = conn.execute("SELECT flag_type, event_ids_json FROM flags").fetchall()
        assert len(fl) == 1
        assert fl[0]["flag_type"] == "sequence_inversion"
        assert json.loads(fl[0]["event_ids_json"]) == ["g2", "g3"]
        for eid in ("g2", "g3"):
            row = conn.execute("SELECT clock_status, best_utc FROM events WHERE event_id=?", (eid,)).fetchone()
            assert row["clock_status"] == "conflicting"
            assert row["best_utc"] is None
    finally:
        conn.close()


def test_three_unlogged_segments_and_unseen_offsets(tmp_path: Path):
    """Fix 2: Support 3+ unlogged clock segments with unseen offsets and verify containment & width."""
    base = datetime(2025, 11, 20, 14, 0, 0, tzinfo=timezone.utc)
    true_offsets = {1: 0.0, 2: 0.0, 3: 0.0, 4: -4317.0, 5: -4317.0, 6: -4317.0, 7: 8123.0, 8: 8123.0, 9: 8123.0}
    true_times = {}
    records = []
    for s in range(1, 10):
        t_true = base + timedelta(seconds=s * 40)
        true_times[f"t3_{s}"] = t_true
        local_dt = t_true - timedelta(seconds=true_offsets[s])
        records.append(
            f"t3_{s},{s},{local_dt.strftime('%Y-%m-%d %H:%M:%S')},{(t_true + timedelta(seconds=1.2)).strftime('%Y-%m-%dT%H:%M:%S.%f')[:23]}+00:00,msg {s}"
        )
    # Shuffle input order while preserving seq
    random.Random(123).shuffle(records)
    csv_text = "event_id,seq,ts,ack,msg\n" + "\n".join(records)

    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 2.0}},
            },
            "cases": {
                "case_3seg": {
                    "sources": [{
                        "source_id": "s_3seg",
                        "source_type": "firewall",
                        "file_name": "seg3.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq",
                        "sequence_trusted": True,
                        "clock_domain": "d3",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["ack"],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"seg3.csv": csv_text},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        segs = conn.execute("SELECT * FROM clock_segments WHERE source_id='s_3seg' ORDER BY start_seq").fetchall()
        assert len(segs) == 3
        assert abs(segs[0]["offset_s"] - 0.0) < 1.5
        assert abs(segs[1]["offset_s"] - (-4317.0)) < 1.5
        assert abs(segs[2]["offset_s"] - 8123.0) < 1.5

        for eid, t_true in true_times.items():
            ev = conn.execute("SELECT earliest_utc, latest_utc FROM events WHERE event_id=?", (eid,)).fetchone()
            e_dt = datetime.fromisoformat(ev["earliest_utc"])
            l_dt = datetime.fromisoformat(ev["latest_utc"])
            assert e_dt <= t_true < l_dt
            assert (l_dt - e_dt).total_seconds() <= 4.05
    finally:
        conn.close()


def test_reference_clock_dst_fallback_consistent_and_ordered(tmp_path: Path):
    """Fix 3: Reference clock DST fall-back preserves both candidates and updates events summary."""
    csv_text = (
        "event_id,ts,msg\n"
        "e_pre,2026-11-01 00:50:00,before dst\n"
        "e_amb,2026-11-01 01:30:00,dst ambiguous\n"
        "e_post,2026-11-01 02:10:00,after dst\n"
    )
    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {"min_anchors_per_segment": 2, "max_anchor_iqr_s": 15.0, "outlier_threshold_s": 30.0},
            "cases": {
                "case_dst": {
                    "sources": [{
                        "source_id": "s_dst",
                        "source_type": "web_proxy",
                        "file_name": "dst.csv",
                        "format": "csv",
                        "tz": "America/New_York",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "d_dst",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"dst.csv": csv_text},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ev = conn.execute("SELECT * FROM events WHERE event_id='e_amb'").fetchone()
        assert ev["time_basis"] == "explicit"
        assert ev["best_utc"] is None
        assert ev["earliest_utc"] == "2026-11-01T05:30:00+00:00"
        assert ev["latest_utc"] == "2026-11-01T06:30:01+00:00"
        cands = conn.execute("SELECT * FROM event_intervals WHERE event_id='e_amb' AND stage='final'").fetchall()
        assert len(cands) == 2

        G = nx.DiGraph([(r["src_event"], r["dst_event"]) for r in conn.execute("SELECT src_event, dst_event FROM edges WHERE edge_type='order'")])
        assert nx.has_path(G, "e_pre", "e_amb")
        assert nx.has_path(G, "e_amb", "e_post")
    finally:
        conn.close()


def test_consecutive_missing_timestamps_transitive_bounds(tmp_path: Path):
    """Fix 4: Two+ consecutive missing timestamps receive transitive bounds without artificial best_utc."""
    base = datetime(2025, 9, 5, 8, 10, 0, tzinfo=timezone.utc)
    csv_text = (
        "event_id,seq,ts,msg\n"
        f"m1,1,{(base + timedelta(seconds=30)).strftime('%Y-%m-%d %H:%M:%S')},known start\n"
        "m2,2,,missing 1\n"
        "m3,3,,missing 2\n"
        f"m4,4,{(base + timedelta(seconds=120)).strftime('%Y-%m-%d %H:%M:%S')},known end\n"
    )
    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {"min_anchors_per_segment": 2, "max_anchor_iqr_s": 15.0, "outlier_threshold_s": 30.0},
            "cases": {
                "case_gap": {
                    "sources": [{
                        "source_id": "s_gap",
                        "source_type": "app_db",
                        "file_name": "gap.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq",
                        "sequence_trusted": True,
                        "clock_domain": "d_gap",
                        "reference_clock": True,
                        "eligible_anchor_fields": [],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"gap.csv": csv_text},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        for eid in ("m2", "m3"):
            r = conn.execute("SELECT time_basis, earliest_utc, latest_utc, best_utc FROM events WHERE event_id=?", (eid,)).fetchone()
            assert r["time_basis"] == "bounded"
            assert r["best_utc"] is None
            assert r["earliest_utc"] == "2025-09-05T08:10:30+00:00"
            assert r["latest_utc"] == "2025-09-05T08:12:01+00:00"
    finally:
        conn.close()


def test_two_anchor_disagreement_and_three_anchor_outlier(tmp_path: Path):
    """Fix 5: N=2 anchors disagreeing by 28s must be rejected; N=3 with 1 outlier must accept 2 inliers."""
    csv_disagree = (
        "event_id,ts,ack,msg\n"
        "d1,2025-08-01 10:00:00,2025-08-01T10:00:00+00:00,a1\n"
        "d2,2025-08-01 10:01:00,2025-08-01T10:01:28+00:00,a2\n"
    )
    csv_outlier = (
        "event_id,ts,ack,msg\n"
        "o1,2025-08-01 10:00:00,2025-08-01T10:05:00+00:00,in1\n"
        "o2,2025-08-01 10:01:00,2025-08-01T10:06:00+00:00,in2\n"
        "o3,2025-08-01 10:02:00,2025-08-01T10:08:40+00:00,out\n"
    )
    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}},
            },
            "cases": {
                "case_small": {
                    "sources": [
                        {
                            "source_id": "s_disagree",
                            "source_type": "custom_log",
                            "file_name": "disagree.csv",
                            "format": "csv",
                            "tz": "UTC",
                            "timestamp_field": "ts",
                            "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                            "granularity_s": 1.0,
                            "rounding": "floor",
                            "sequence_field": None,
                            "sequence_trusted": False,
                            "clock_domain": "d1",
                            "reference_clock": False,
                            "eligible_anchor_fields": ["ack"],
                            "message_field": "msg",
                        },
                        {
                            "source_id": "s_outlier3",
                            "source_type": "custom_log",
                            "file_name": "outlier.csv",
                            "format": "csv",
                            "tz": "UTC",
                            "timestamp_field": "ts",
                            "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                            "granularity_s": 1.0,
                            "rounding": "floor",
                            "sequence_field": None,
                            "sequence_trusted": False,
                            "clock_domain": "d2",
                            "reference_clock": False,
                            "eligible_anchor_fields": ["ack"],
                            "message_field": "msg",
                        },
                    ]
                }
            },
        },
        {"disagree.csv": csv_disagree, "outlier.csv": csv_outlier},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        assert conn.execute("SELECT clock_state FROM sources WHERE source_id='s_disagree'").fetchone()[0] == "unknown_clock_state"
        assert conn.execute("SELECT COUNT(*) FROM clock_segments WHERE source_id='s_disagree'").fetchone()[0] == 0
        assert conn.execute("SELECT clock_state FROM sources WHERE source_id='s_outlier3'").fetchone()[0] == "single_offset"
        seg = conn.execute("SELECT offset_s, evidence_text FROM clock_segments WHERE source_id='s_outlier3'").fetchone()
        assert abs(seg["offset_s"] - 300.0) <= 1.0
        assert "o3" in seg["evidence_text"]
        assert conn.execute("SELECT clock_status FROM events WHERE event_id='o3'").fetchone()[0] == "conflicting"
        assert conn.execute("SELECT clock_status FROM events WHERE event_id='o1'").fetchone()[0] == "anchor_verified"
    finally:
        conn.close()


def test_fractional_second_anchor_uncertainty_and_width(tmp_path: Path):
    """Astra regression: Fractional-second anchors produce tighter interval bounds than 1s-floored anchors."""
    csv_frac = (
        "event_id,ts,ack,msg\n"
        "f1,2026-06-16 09:00:00,2026-06-16T09:05:00.5+00:00,m1\n"
        "f2,2026-06-16 09:01:00,2026-06-16T09:06:00.5+00:00,m2\n"
        "f3,2026-06-16 09:02:00,,m3\n"
    )
    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}},
            },
            "cases": {
                "case_frac": {
                    "sources": [{
                        "source_id": "s_frac",
                        "source_type": "web_proxy",
                        "file_name": "frac.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": None,
                        "sequence_trusted": False,
                        "clock_domain": "d_frac",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["ack"],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"frac.csv": csv_frac},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        ev = conn.execute("SELECT earliest_utc, latest_utc FROM events WHERE event_id='f3'").fetchone()
        e_dt = datetime.fromisoformat(ev["earliest_utc"])
        l_dt = datetime.fromisoformat(ev["latest_utc"])
        true_t = datetime(2026, 6, 16, 9, 7, 0, 500000, tzinfo=timezone.utc)
        assert e_dt <= true_t < l_dt
        # Fractional 0.1s precision gives [299.5, 300.6] offset width (1.1s) + 1.0s local = 2.1s total (vs 3.0s for 1s-floored)
        assert (l_dt - e_dt).total_seconds() < 2.2
    finally:
        conn.close()


def test_multiline_csv_and_missing_seq_handling(tmp_path: Path):
    """Fix 6 & 7: Quoted multiline CSV preserves physical line_no/raw_text; missing seq stays unknown_clock_period."""
    csv_text = (
        "event_id,seq,ts,ack,msg\n"
        'ml1,1,2026-06-16 09:00:00,2026-06-16T09:00:00+00:00,"line one\nline two"\n'
        "ml2,2,2026-06-16 09:01:00,2026-06-16T09:01:00+00:00,single\n"
        "ml_noseq,,2026-06-16 09:02:00,,missing seq\n"
    )
    db_path = _run_custom_case(
        tmp_path,
        {
            "version": 1,
            "anchor_policy": {
                "min_anchors_per_segment": 2,
                "max_anchor_iqr_s": 15.0,
                "outlier_threshold_s": 30.0,
                "approved_fields": {"ack": {"delay_min_s": 0.0, "delay_max_s": 0.0}},
            },
            "cases": {
                "case_ml": {
                    "sources": [{
                        "source_id": "s_ml",
                        "source_type": "custom_app",
                        "file_name": "ml.csv",
                        "format": "csv",
                        "tz": "UTC",
                        "timestamp_field": "ts",
                        "timestamp_formats": ["%Y-%m-%d %H:%M:%S"],
                        "granularity_s": 1.0,
                        "rounding": "floor",
                        "sequence_field": "seq",
                        "sequence_trusted": True,
                        "clock_domain": "d_ml",
                        "reference_clock": False,
                        "eligible_anchor_fields": ["ack"],
                        "message_field": "msg",
                    }]
                }
            },
        },
        {"ml.csv": csv_text},
    )
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        r1 = conn.execute("SELECT line_no, raw_text, message FROM events WHERE event_id='ml1'").fetchone()
        r2 = conn.execute("SELECT line_no FROM events WHERE event_id='ml2'").fetchone()
        r_ns = conn.execute("SELECT clock_status, time_basis, earliest_utc FROM events WHERE event_id='ml_noseq'").fetchone()
        assert r1["line_no"] == 2
        assert r1["message"] == "line one\nline two"
        assert "\n" in r1["raw_text"]
        assert r2["line_no"] == 4
        assert r_ns["clock_status"] == "unknown_clock_period"
        assert r_ns["time_basis"] == "unknown"
        assert r_ns["earliest_utc"] is None
    finally:
        conn.close()


def test_v2_containment_conflicting_consistency_and_anchor_provenance(tmp_path: Path):
    """Astra audit checks on generated dataset: 100% non-conflicting containment, 0 conflicting best_utc, provenance."""
    data_dir = tmp_path / "data"
    run_all(data_dir=data_dir, schema_path="schema.sql", seed=42)
    gt = json.loads((data_dir / "ground_truth.json").read_text(encoding="utf-8"))
    true_map = {e["event_id"]: datetime.fromisoformat(e["true_utc"]) for e in gt["events"]}

    conn = sqlite3.connect(str(data_dir / "chronotrust.db"))
    conn.row_factory = sqlite3.Row
    try:
        # 1. All ev_off_win_009..014 now contain their true timestamps within tight intervals
        for i in range(9, 15):
            eid = f"ev_off_win_{i:03d}"
            ev = conn.execute("SELECT earliest_utc, latest_utc FROM events WHERE event_id=?", (eid,)).fetchone()
            e_dt = datetime.fromisoformat(ev["earliest_utc"])
            l_dt = datetime.fromisoformat(ev["latest_utc"])
            assert e_dt <= true_map[eid] < l_dt
            assert (l_dt - e_dt).total_seconds() <= 5.0

        # 2. Zero conflicting events retain non-null best_utc
        assert conn.execute("SELECT COUNT(*) FROM events WHERE clock_status='conflicting' AND best_utc IS NOT NULL").fetchone()[0] == 0

        # 3. Zero interval_precedence order edges touch conflicting events
        bad_interval_edges = conn.execute(
            """
            SELECT e.*
            FROM edges e
            JOIN events es ON e.src_event = es.event_id
            JOIN events ed ON e.dst_event = ed.event_id
            WHERE e.edge_type = 'order'
              AND e.reason LIKE '%interval_precedence%'
              AND (es.clock_status = 'conflicting' OR ed.clock_status = 'conflicting')
            """
        ).fetchall()
        assert len(bad_interval_edges) == 0

        # 4. Anchor provenance distinguishes candidate, policy-validated, inliers, and rejected outliers
        prov = summarize_anchor_provenance(conn)
        assert prov["candidate_anchors"] == 22
        assert prov["policy_validated_anchors"] == 20
        assert prov["policy_rejected_anchors"] == 2
        assert prov["segment_estimation_inliers"] == 19
        assert prov["rejected_outliers_count"] == 1
        assert "ev_off_win_006" in prov["segment_rejection_notes"][0]["details"]
    finally:
        conn.close()


@pytest.mark.parametrize("seed", [7, 42, 101, 2026])
def test_multiple_seeds_clean_and_deterministic(tmp_path: Path, seed: int):
    """Verify deterministic reconstruction and zero clean-case false flags across multiple seeds."""
    d1 = tmp_path / f"s_{seed}_a"
    d2 = tmp_path / f"s_{seed}_b"
    run_all(data_dir=d1, schema_path="schema.sql", seed=seed)
    run_all(data_dir=d2, schema_path="schema.sql", seed=seed)

    gt = json.loads((d1 / "ground_truth.json").read_text(encoding="utf-8"))
    clean_ids = set(gt["clean_case_event_ids"])

    c1 = sqlite3.connect(str(d1 / "chronotrust.db"))
    c2 = sqlite3.connect(str(d2 / "chronotrust.db"))
    try:
        for table in ("sources", "events", "event_intervals", "anchors", "clock_segments", "flags", "edges"):
            assert c1.execute(f"SELECT * FROM {table}").fetchall() == c2.execute(f"SELECT * FROM {table}").fetchall()
        for row in c1.execute("SELECT event_ids_json FROM flags").fetchall():
            assert set(json.loads(row[0])).isdisjoint(clean_ids)
    finally:
        c1.close()
        c2.close()
