"""Tests for exact SQLite schema compatibility, reproducibility, and ground-truth isolation."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from ingest.pipeline import ingest_dataset
from run_pipeline import run_all
from trust.engine import run_forensic_reasoning


ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?\+00:00$")


EXPECTED_COLUMNS = {
    "sources": [
        ("source_id", "TEXT", 0, 1),
        ("case_id", "TEXT", 1, 0),
        ("file_name", "TEXT", 1, 0),
        ("sha256", "TEXT", 1, 0),
        ("tz", "TEXT", 0, 0),
        ("granularity_s", "REAL", 0, 0),
        ("sequence_trusted", "INTEGER", 1, 0),
        ("clock_state", "TEXT", 1, 0),
    ],
    "events": [
        ("event_id", "TEXT", 0, 1),
        ("source_id", "TEXT", 1, 0),
        ("file_name", "TEXT", 1, 0),
        ("line_no", "INTEGER", 1, 0),
        ("raw_text", "TEXT", 1, 0),
        ("raw_timestamp", "TEXT", 0, 0),
        ("sequence_value", "INTEGER", 0, 0),
        ("local_time_naive", "TEXT", 0, 0),
        ("normalized_utc", "TEXT", 0, 0),
        ("earliest_utc", "TEXT", 0, 0),
        ("latest_utc", "TEXT", 0, 0),
        ("best_utc", "TEXT", 0, 0),
        ("time_basis", "TEXT", 1, 0),
        ("segment_id", "TEXT", 0, 0),
        ("clock_status", "TEXT", 1, 0),
        ("message", "TEXT", 1, 0),
        ("entities_json", "TEXT", 1, 0),
    ],
    "event_intervals": [
        ("event_id", "TEXT", 1, 1),
        ("candidate_id", "TEXT", 1, 2),
        ("stage", "TEXT", 1, 3),
        ("earliest_utc", "TEXT", 1, 0),
        ("latest_utc", "TEXT", 1, 0),
        ("segment_id", "TEXT", 0, 0),
    ],
    "anchors": [
        ("anchor_id", "TEXT", 0, 1),
        ("event_id", "TEXT", 1, 0),
        ("local_time_naive", "TEXT", 0, 0),
        ("trusted_utc", "TEXT", 1, 0),
        ("skew_s", "REAL", 0, 0),
        ("validated", "INTEGER", 1, 0),
        ("field_used", "TEXT", 1, 0),
    ],
    "clock_segments": [
        ("segment_id", "TEXT", 0, 1),
        ("source_id", "TEXT", 1, 0),
        ("start_seq", "INTEGER", 0, 0),
        ("end_seq", "INTEGER", 0, 0),
        ("offset_s", "REAL", 0, 0),
        ("method", "TEXT", 1, 0),
        ("boundary_uncertain", "INTEGER", 1, 0),
        ("evidence_text", "TEXT", 1, 0),
    ],
    "flags": [
        ("flag_id", "TEXT", 0, 1),
        ("flag_type", "TEXT", 1, 0),
        ("explanation", "TEXT", 1, 0),
        ("event_ids_json", "TEXT", 1, 0),
    ],
    "edges": [
        ("src_event", "TEXT", 1, 1),
        ("dst_event", "TEXT", 1, 2),
        ("edge_type", "TEXT", 1, 3),
        ("reason", "TEXT", 1, 0),
    ],
    "run_metrics": [
        ("run_id", "TEXT", 0, 1),
        ("event_count", "INTEGER", 1, 0),
        ("elapsed_s", "REAL", 1, 0),
    ],
}


def test_exact_sqlite_schema_and_contract_formats(tmp_path: Path):
    data_dir = tmp_path / "data"
    res = run_all(data_dir=data_dir, schema_path="schema.sql", seed=42)
    assert res["event_count"] == 68

    conn = sqlite3.connect(str(data_dir / "chronotrust.db"))
    conn.row_factory = sqlite3.Row
    try:
        for table, expected_cols in EXPECTED_COLUMNS.items():
            info = conn.execute(f"PRAGMA table_info({table})").fetchall()
            actual_cols = [(r["name"], r["type"], r["notnull"], r["pk"]) for r in info]
            assert actual_cols == expected_cols, f"Schema mismatch on {table}: {actual_cols}"

        # UTC strings must end with +00:00
        for col in ("normalized_utc", "earliest_utc", "latest_utc", "best_utc"):
            vals = [r[0] for r in conn.execute(f"SELECT {col} FROM events WHERE {col} IS NOT NULL").fetchall()]
            assert all(ISO_UTC_RE.match(v) for v in vals), f"Invalid ISO UTC in events.{col}"

        for r in conn.execute("SELECT earliest_utc, latest_utc FROM event_intervals").fetchall():
            assert ISO_UTC_RE.match(r["earliest_utc"]) and ISO_UTC_RE.match(r["latest_utc"])

        for r in conn.execute("SELECT trusted_utc FROM anchors").fetchall():
            assert ISO_UTC_RE.match(r["trusted_utc"])

        # Boolean columns strictly 0 or 1
        assert {r[0] for r in conn.execute("SELECT sequence_trusted FROM sources")} <= {0, 1}
        assert {r[0] for r in conn.execute("SELECT validated FROM anchors")} <= {0, 1}
        assert {r[0] for r in conn.execute("SELECT boundary_uncertain FROM clock_segments")} <= {0, 1}

        # Valid JSON columns
        for r in conn.execute("SELECT entities_json FROM events").fetchall():
            assert isinstance(json.loads(r["entities_json"]), dict)
        for r in conn.execute("SELECT event_ids_json FROM flags").fetchall():
            assert isinstance(json.loads(r["event_ids_json"]), list)

        # run_metrics recorded
        rm = conn.execute("SELECT event_count, elapsed_s FROM run_metrics").fetchall()
        assert len(rm) == 1
        assert rm[0]["event_count"] == 68
        assert rm[0]["elapsed_s"] > 0.0
    finally:
        conn.close()


def test_reproducibility_across_runs(tmp_path: Path):
    d1 = tmp_path / "run1"
    d2 = tmp_path / "run2"
    run_all(data_dir=d1, schema_path="schema.sql", seed=42)
    run_all(data_dir=d2, schema_path="schema.sql", seed=42)

    assert (d1 / "ground_truth.json").read_text(encoding="utf-8") == (d2 / "ground_truth.json").read_text(encoding="utf-8")
    assert (d1 / "source_profiles.yaml").read_text(encoding="utf-8") == (d2 / "source_profiles.yaml").read_text(encoding="utf-8")

    c1 = sqlite3.connect(str(d1 / "chronotrust.db"))
    c2 = sqlite3.connect(str(d2 / "chronotrust.db"))
    try:
        for table in ("sources", "events", "event_intervals", "anchors", "clock_segments", "flags", "edges"):
            rows1 = c1.execute(f"SELECT * FROM {table}").fetchall()
            rows2 = c2.execute(f"SELECT * FROM {table}").fetchall()
            assert rows1 == rows2, f"Non-reproducible table: {table}"
    finally:
        c1.close()
        c2.close()


def test_engine_runs_without_ground_truth_file(tmp_path: Path):
    data_dir = tmp_path / "data"
    run_all(data_dir=data_dir, schema_path="schema.sql", seed=42)
    (data_dir / "ground_truth.json").unlink()
    assert not (data_dir / "ground_truth.json").exists()

    db2 = tmp_path / "isolated.db"
    config, ingested = ingest_dataset(
        profiles_path=data_dir / "source_profiles.yaml",
        cases_root=data_dir / "cases",
        db_path=db2,
        schema_path="schema.sql",
    )
    run_forensic_reasoning(db_path=db2, config=config, ingested_records=ingested)
    conn = sqlite3.connect(str(db2))
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 68
        assert conn.execute("SELECT COUNT(*) FROM flags").fetchone()[0] == 5
    finally:
        conn.close()
