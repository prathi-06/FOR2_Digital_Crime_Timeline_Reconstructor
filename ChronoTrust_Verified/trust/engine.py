"""Orchestration of M3 (anchors & segments) and M4 (partial-order reasoning)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from ingest.profiles import DatasetConfig
from trust.anchors import discover_and_validate_anchors
from trust.ordering import reconstruct_partial_order
from trust.segments import compute_clock_segments_and_correct


def run_forensic_reasoning(
    db_path: str | Path,
    config: DatasetConfig,
    ingested_records: list[dict[str, Any]],
) -> None:
    """Execute M3 and M4 stages on the ingested SQLite database."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        anchors = discover_and_validate_anchors(conn, config, ingested_records)
        inverted_pairs = compute_clock_segments_and_correct(conn, config, ingested_records, anchors)
        reconstruct_partial_order(conn, config, ingested_records, inverted_pairs)
        conn.commit()
    finally:
        conn.close()
