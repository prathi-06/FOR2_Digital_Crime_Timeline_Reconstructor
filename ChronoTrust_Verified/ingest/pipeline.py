"""M2 ingestion and timestamp normalization pipeline."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from ingest.db import init_db
from ingest.parser import format_utc, parse_and_normalize_timestamp, read_source_records, sha256_file
from ingest.profiles import DatasetConfig, SourceProfile, load_profiles


def _extract_entities(fields: dict[str, Any], profile: SourceProfile) -> dict[str, str]:
    entities: dict[str, str] = {}
    for canonical_key in ("user", "ip", "session", "host", "request_id"):
        col = profile.entity_fields.get(canonical_key)
        if not col:
            continue
        val = fields.get(col)
        if val is not None and str(val).strip() != "":
            entities[canonical_key] = str(val).strip()
    return entities


def _parse_int_or_none(val: Any) -> int | None:
    if val is None:
        return None
    s = str(val).strip()
    if s == "":
        return None
    return int(s)


def ingest_dataset(
    profiles_path: str | Path,
    cases_root: str | Path,
    db_path: str | Path,
    schema_path: str | Path = "schema.sql",
) -> tuple[DatasetConfig, list[dict[str, Any]]]:
    """Ingest all sources declared in profiles_path into db_path (M2 stage).

    Returns the loaded DatasetConfig and a list of raw-record metadata dicts
    (used downstream by M3/M4 without needing to re-read CSV/JSON files).
    """
    config = load_profiles(profiles_path)
    cases_dir = Path(cases_root)
    conn = init_db(db_path, schema_path=schema_path, reset=True)

    ingested_records: list[dict[str, Any]] = []
    seen_event_ids: set[str] = set()
    tz_mismatch_flags: list[tuple[str, str, str]] = []

    try:
        for profile in config.sources:
            src_path = cases_dir / profile.file_name
            file_hash = sha256_file(src_path)
            initial_clock_state = "reference_clock" if profile.reference_clock else "unknown_clock_state"

            conn.execute(
                """
                INSERT INTO sources (
                    source_id, case_id, file_name, sha256, tz,
                    granularity_s, sequence_trusted, clock_state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile.source_id,
                    profile.case_id,
                    profile.file_name,
                    file_hash,
                    profile.tz,
                    profile.granularity_s,
                    1 if profile.sequence_trusted else 0,
                    initial_clock_state,
                ),
            )

            records = read_source_records(src_path, profile.file_format)
            seen_sequence = set()
            for rec in records:
                fields = rec.fields
                ev_id_raw = fields.get(profile.event_id_field) if profile.event_id_field else None
                event_id = str(ev_id_raw).strip() if ev_id_raw is not None and str(ev_id_raw).strip() else f"{profile.source_id}__{rec.line_no}"
                if event_id in seen_event_ids:
                    raise ValueError(f"Duplicate event_id '{event_id}' across dataset")
                seen_event_ids.add(event_id)

                seq_val = _parse_int_or_none(fields.get(profile.sequence_field)) if profile.sequence_field else None
                if profile.sequence_trusted and seq_val is not None:
                    if seq_val in seen_sequence:
                        raise ValueError(f"Duplicate trusted sequence in {profile.source_id}. Disable sequence trust or supply unique values.")
                    seen_sequence.add(seq_val)
                raw_ts = fields.get(profile.timestamp_field)
                ts_res = parse_and_normalize_timestamp(raw_ts, profile)

                message = str(fields.get(profile.message_field) or "")
                entities = _extract_entities(fields, profile)
                entities_json = json.dumps(entities, sort_keys=True)

                # Initial M2 bounds (before M3 clock correction & M4 temporal reasoning):
                # Reference clocks with a single unambiguous normalized interval get explicit bounds;
                # unverified clocks retain normalized intervals only and keep final bounds NULL.
                earliest_utc: str | None = None
                latest_utc: str | None = None
                best_utc: str | None = None
                time_basis = "unknown"
                clock_status = "unknown_clock_period"

                if profile.reference_clock and ts_res.candidates and not ts_res.timezone_mismatch:
                    earliest_utc = format_utc(min(c.earliest_utc for c in ts_res.candidates))
                    latest_utc = format_utc(max(c.latest_utc for c in ts_res.candidates))
                    best_utc = ts_res.normalized_utc if len(ts_res.candidates) == 1 else None
                    time_basis = "explicit"
                    clock_status = "single_source"
                elif ts_res.timezone_mismatch:
                    clock_status = "conflicting"
                    tz_mismatch_flags.append(
                        (
                            f"flag_tz_{event_id}",
                            event_id,
                            f"Explicit timestamp offset in '{ts_res.raw_timestamp}' conflicts with declared source timezone '{profile.tz}' ({profile.source_id}).",
                        )
                    )

                conn.execute(
                    """
                    INSERT INTO events (
                        event_id, source_id, file_name, line_no, raw_text, raw_timestamp,
                        sequence_value, local_time_naive, normalized_utc,
                        earliest_utc, latest_utc, best_utc,
                        time_basis, segment_id, clock_status, message, entities_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        profile.source_id,
                        profile.file_name,
                        rec.line_no,
                        rec.raw_text,
                        ts_res.raw_timestamp,
                        seq_val,
                        ts_res.local_time_naive,
                        ts_res.normalized_utc,
                        earliest_utc,
                        latest_utc,
                        best_utc,
                        time_basis,
                        None,
                        clock_status,
                        message,
                        entities_json,
                    ),
                )

                for cand in ts_res.candidates:
                    e_str = format_utc(cand.earliest_utc)
                    l_str = format_utc(cand.latest_utc)
                    conn.execute(
                        """
                        INSERT INTO event_intervals (
                            event_id, candidate_id, stage, earliest_utc, latest_utc, segment_id
                        ) VALUES (?, ?, 'normalized', ?, ?, NULL)
                        """,
                        (event_id, cand.candidate_id, e_str, l_str),
                    )
                    if profile.reference_clock and not ts_res.timezone_mismatch:
                        conn.execute(
                            """
                            INSERT INTO event_intervals (
                                event_id, candidate_id, stage, earliest_utc, latest_utc, segment_id
                            ) VALUES (?, ?, 'final', ?, ?, NULL)
                            """,
                            (event_id, cand.candidate_id, e_str, l_str),
                        )

                ingested_records.append(
                    {
                        "event_id": event_id,
                        "case_id": profile.case_id,
                        "source_id": profile.source_id,
                        "fields": fields,
                        "entities": entities,
                        "ts_res": ts_res,
                        "seq_val": seq_val,
                    }
                )

        for flag_id, ev_id, explanation in tz_mismatch_flags:
            conn.execute(
                """
                INSERT INTO flags (flag_id, flag_type, explanation, event_ids_json)
                VALUES (?, 'timezone_mismatch', ?, ?)
                """,
                (flag_id, explanation, json.dumps([ev_id])),
            )

        conn.commit()
    finally:
        conn.close()

    return config, ingested_records
