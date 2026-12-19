"""Tests for M1 synthetic generator and M2 ingestion & normalization."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from gen.generator import generate_dataset
from ingest.parser import parse_and_normalize_timestamp, sha256_file
from ingest.pipeline import ingest_dataset
from ingest.profiles import SourceProfile


def _make_profile(**overrides) -> SourceProfile:
    base = dict(
        source_id="src_test",
        case_id="case_test",
        source_type="web_proxy",
        file_name="test.csv",
        file_format="csv",
        tz="UTC",
        timestamp_field="timestamp",
        timestamp_formats=["%Y-%m-%d %H:%M:%S"],
        granularity_s=1.0,
        rounding="floor",
        sequence_field=None,
        sequence_trusted=False,
        clock_domain="test",
        reference_clock=True,
        eligible_anchor_fields=[],
        message_field="message",
    )
    base.update(overrides)
    return SourceProfile(**base)


def test_timestamp_formats_and_timezones():
    prof_ny = _make_profile(tz="America/New_York", timestamp_formats=["%Y-%m-%d %H:%M:%S"])
    res = parse_and_normalize_timestamp("2026-06-15 10:00:00", prof_ny)
    assert res.local_time_naive == "2026-06-15T10:00:00"
    assert res.normalized_utc == "2026-06-15T14:00:00+00:00"
    assert len(res.candidates) == 1
    assert res.candidates[0].earliest_utc.isoformat() == "2026-06-15T14:00:00+00:00"
    assert res.candidates[0].latest_utc.isoformat() == "2026-06-15T14:00:01+00:00"


def test_minute_granularity_half_open_interval():
    prof_ist = _make_profile(tz="Asia/Kolkata", timestamp_formats=["%Y-%m-%d %H:%M"], granularity_s=60.0, rounding="floor")
    res = parse_and_normalize_timestamp("2026-06-15 19:32", prof_ist)
    assert len(res.candidates) == 1
    c = res.candidates[0]
    assert c.earliest_utc.isoformat() == "2026-06-15T14:02:00+00:00"
    assert c.latest_utc.isoformat() == "2026-06-15T14:03:00+00:00"


def test_ambiguous_date_format_creates_multiple_candidates():
    prof = _make_profile(tz="UTC", timestamp_formats=["%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"])
    res = parse_and_normalize_timestamp("03/04/2026 12:00:00", prof)
    assert res.local_time_naive is None
    assert res.normalized_utc is None
    assert len(res.candidates) == 2
    starts = {c.earliest_utc.isoformat() for c in res.candidates}
    assert starts == {"2026-03-04T12:00:00+00:00", "2026-04-03T12:00:00+00:00"}


def test_dst_fallback_creates_multiple_candidates():
    # 2026-11-01 01:30:00 occurs twice in America/New_York
    prof = _make_profile(tz="America/New_York", timestamp_formats=["%Y-%m-%d %H:%M:%S"])
    res = parse_and_normalize_timestamp("2026-11-01 01:30:00", prof)
    assert res.local_time_naive == "2026-11-01T01:30:00"
    assert res.normalized_utc is None
    assert len(res.candidates) == 2
    starts = {c.earliest_utc.isoformat() for c in res.candidates}
    assert starts == {"2026-11-01T05:30:00+00:00", "2026-11-01T06:30:00+00:00"}


def test_missing_timestamp_and_missing_timezone():
    prof = _make_profile(tz=None)
    res_missing = parse_and_normalize_timestamp("", prof)
    assert res_missing.raw_timestamp is None
    assert res_missing.normalized_utc is None
    assert res_missing.candidates == []

    res_no_tz = parse_and_normalize_timestamp("2026-06-18 08:05:00", prof)
    assert res_no_tz.local_time_naive == "2026-06-18T08:05:00"
    assert res_no_tz.normalized_utc is None
    assert res_no_tz.candidates == []


def test_timezone_mismatch_flagged():
    prof = _make_profile(tz="America/New_York", timestamp_formats=["%Y-%m-%dT%H:%M:%S%z"])
    res = parse_and_normalize_timestamp("2026-06-17T16:46:40+05:30", prof)
    assert res.timezone_mismatch is True


def test_m1_m2_end_to_end_and_schema(tmp_path: Path):
    data_dir = tmp_path / "data"
    summary = generate_dataset(data_dir=data_dir, seed=42)
    assert summary["case_count"] == 4
    assert summary["event_count"] > 60

    gt = json.loads((data_dir / "ground_truth.json").read_text(encoding="utf-8"))
    assert len(gt["events"]) == summary["event_count"]
    assert len(gt["clean_case_event_ids"]) > 0

    db_path = data_dir / "chronotrust.db"
    ingest_dataset(
        profiles_path=data_dir / "source_profiles.yaml",
        cases_root=data_dir / "cases",
        db_path=db_path,
        schema_path="schema.sql",
    )

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"sources", "events", "event_intervals", "anchors", "clock_segments", "flags", "edges", "run_metrics"} <= tables

        ev_count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        assert ev_count == summary["event_count"]

        # Verify SHA-256 integrity of ingested sources
        for row in conn.execute("SELECT file_name, sha256 FROM sources").fetchall():
            assert row["sha256"] == sha256_file(data_dir / "cases" / row["file_name"])

        # Unverified clock source must not have final absolute bounds yet
        unverified = conn.execute(
            "SELECT earliest_utc, latest_utc, best_utc, time_basis FROM events WHERE source_id = 'src_off_win'"
        ).fetchall()
        assert len(unverified) == 14
        assert all(r["earliest_utc"] is None and r["time_basis"] == "unknown" for r in unverified)

        # Ambiguous date format event has 2 normalized intervals and NULL normalized_utc
        amb = conn.execute("SELECT local_time_naive, normalized_utc FROM events WHERE event_id = 'ev_con_insuff_001'").fetchone()
        assert amb["local_time_naive"] is None
        assert amb["normalized_utc"] is None
        cands = conn.execute("SELECT COUNT(*) FROM event_intervals WHERE event_id = 'ev_con_insuff_001' AND stage = 'normalized'").fetchone()[0]
        assert cands == 2
    finally:
        conn.close()
