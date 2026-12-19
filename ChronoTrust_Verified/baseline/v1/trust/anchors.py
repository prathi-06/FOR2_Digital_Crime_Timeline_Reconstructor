"""M3 time-anchor discovery, delay-bound compensation, and policy validation."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from ingest.parser import format_utc, parse_utc
from ingest.profiles import AnchorPolicy, DatasetConfig, SourceProfile


@dataclass
class AnchorCandidate:
    """Discovered candidate time anchor for an event."""

    anchor_id: str
    event_id: str
    source_id: str
    case_id: str
    sequence_value: int | None
    local_time_naive: str | None
    trusted_utc: str
    skew_s: float | None
    validated: bool
    field_used: str
    delay_min_s: float = 0.0
    delay_max_s: float = 0.0


def discover_and_validate_anchors(
    conn: sqlite3.Connection,
    config: DatasetConfig,
    ingested_records: list[dict[str, Any]],
) -> list[AnchorCandidate]:
    """Discover candidate anchors strictly from declared YAML fields & approved correspondences."""
    policy: AnchorPolicy = config.anchor_policy
    profile_by_src: dict[str, SourceProfile] = {s.source_id: s for s in config.sources}
    rec_by_id: dict[str, dict[str, Any]] = {r["event_id"]: r for r in ingested_records}

    # Load normalized_utc and sequence_value from DB for ingested events
    ev_rows = {
        row["event_id"]: dict(row)
        for row in conn.execute(
            "SELECT event_id, source_id, sequence_value, local_time_naive, normalized_utc FROM events"
        ).fetchall()
    }

    anchors: list[AnchorCandidate] = []
    anchor_counter = 0

    # 1. Field-based anchors from profile.eligible_anchor_fields
    for rec in ingested_records:
        ev_id = rec["event_id"]
        src_id = rec["source_id"]
        profile = profile_by_src[src_id]
        ev_db = ev_rows[ev_id]
        fields = rec["fields"]

        for field_name in profile.eligible_anchor_fields:
            raw_val = fields.get(field_name)
            if raw_val is None or str(raw_val).strip() == "":
                continue
            try:
                ref_dt = parse_utc(str(raw_val))
            except ValueError:
                continue

            is_approved = field_name in policy.approved_fields
            dmin, dmax = policy.approved_fields.get(field_name, (0.0, 0.0))
            delay_mid = (dmin + dmax) / 2.0
            trusted_dt = ref_dt - timedelta(seconds=delay_mid)

            skew_s: float | None = None
            if ev_db["normalized_utc"] is not None:
                norm_dt = parse_utc(ev_db["normalized_utc"])
                skew_s = (trusted_dt - norm_dt).total_seconds()

            anchor_counter += 1
            anchors.append(
                AnchorCandidate(
                    anchor_id=f"anc_{anchor_counter:04d}_{ev_id}",
                    event_id=ev_id,
                    source_id=src_id,
                    case_id=profile.case_id,
                    sequence_value=ev_db["sequence_value"],
                    local_time_naive=ev_db["local_time_naive"],
                    trusted_utc=format_utc(trusted_dt),
                    skew_s=skew_s,
                    validated=bool(is_approved and skew_s is not None),
                    field_used=field_name,
                    delay_min_s=dmin,
                    delay_max_s=dmax,
                )
            )

    # 2. Explicitly approved cross-source correspondences
    for corr in policy.approved_correspondences:
        src_rec = rec_by_id.get(corr.source_event_id)
        ref_rec = rec_by_id.get(corr.ref_event_id)
        if src_rec is None or ref_rec is None:
            continue
        if src_rec["case_id"] != ref_rec["case_id"]:
            continue  # Never allow cross-case anchors
        ref_profile = profile_by_src[ref_rec["source_id"]]
        if not ref_profile.reference_clock:
            continue

        ev_db = ev_rows[corr.source_event_id]
        ref_db = ev_rows[corr.ref_event_id]
        if ref_db["normalized_utc"] is None:
            continue

        ref_dt = parse_utc(ref_db["normalized_utc"])
        delay_mid = (corr.delay_min_s + corr.delay_max_s) / 2.0
        trusted_dt = ref_dt - timedelta(seconds=delay_mid)

        skew_s = None
        if ev_db["normalized_utc"] is not None:
            norm_dt = parse_utc(ev_db["normalized_utc"])
            skew_s = (trusted_dt - norm_dt).total_seconds()

        anchor_counter += 1
        anchors.append(
            AnchorCandidate(
                anchor_id=f"anc_{anchor_counter:04d}_{corr.source_event_id}",
                event_id=corr.source_event_id,
                source_id=src_rec["source_id"],
                case_id=src_rec["case_id"],
                sequence_value=ev_db["sequence_value"],
                local_time_naive=ev_db["local_time_naive"],
                trusted_utc=format_utc(trusted_dt),
                skew_s=skew_s,
                validated=bool(skew_s is not None),
                field_used=f"correspondence:{corr.ref_event_id}",
                delay_min_s=corr.delay_min_s,
                delay_max_s=corr.delay_max_s,
            )
        )

    # Persist anchors table
    for anc in anchors:
        conn.execute(
            """
            INSERT INTO anchors (
                anchor_id, event_id, local_time_naive, trusted_utc,
                skew_s, validated, field_used
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                anc.anchor_id,
                anc.event_id,
                anc.local_time_naive,
                anc.trusted_utc,
                anc.skew_s,
                1 if anc.validated else 0,
                anc.field_used,
            ),
        )

    return anchors
