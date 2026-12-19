"""Check disjoint offset alternatives in storage and in the exported manifest."""
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from eval.records import read_db
from export.timesketch import manifest, rows
from ingest.live_import import build_and_run_live_investigation

ROOT = Path(__file__).resolve().parents[2]
T = datetime(2026, 3, 14, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize("offsets", [(-120, 120), (-150, 60, 390)])
def test_unsequenced_offsets_keep_gaps(tmp_path, offsets):
    def stamp(sec):
        return (T + timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")

    records = ["id,local,ack,msg", f"target,{stamp(0)},,unanchored"]
    for j, delta in enumerate(offsets):
        for k in (0, 1):
            local = j * 600 + k * 30
            records.append(f"a{j}{k},{stamp(local)},{stamp(local + delta)},anchor")
    cfg = dict(original_filename="host.csv", source_id="host", tz="UTC",
               timestamp_field="local", timestamp_formats=["%Y-%m-%dT%H:%M:%SZ"],
               event_id_field="id", message_field="msg", eligible_anchor_fields=["ack"])
    policy = {"approved_fields": {"ack": {"delay_min_s": 0, "delay_max_s": 0}}}
    result = build_and_run_live_investigation(tmp_path, "offsets",
        [("\n".join(records).encode(), cfg)], policy, ROOT / "schema.sql")
    db = read_db(Path(result["db_path"]))
    spans = db.spans("target")
    assert len(spans) == len(offsets)
    for (lo, hi, _, sid), offset in zip(spans, offsets):
        assert lo <= T + timedelta(seconds=offset) < hi
        assert next(s["offset_s"] for s in db.segments if s["segment_id"] == sid) == offset
    assert all(a[1] < b[0] for a, b in zip(spans, spans[1:]))
    assert not any(lo <= T < hi for lo, hi, *_ in spans)
    event = db.events["target"]
    assert event["best_utc"] is None and event["clock_status"] == "unknown_clock_period"
    assert not list(rows(db, ["target"]))
    item, = manifest(db, ["target"])
    assert item["candidate_count"] == len(offsets)
    assert item["final_candidates"].count(" OR ") == len(offsets) - 1
    with sqlite3.connect(result["db_path"]) as conn:
        assert conn.execute("SELECT offset_s FROM clock_segments WHERE segment_id=?",
                            (event["segment_id"],)).fetchone() == (None,)
        assert conn.execute("SELECT COUNT(*) FROM clock_segments WHERE start_seq IS NOT NULL OR end_seq IS NOT NULL").fetchone()[0] == 0
