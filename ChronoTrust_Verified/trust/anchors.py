"""M3 time-anchor discovery, delay-bound compensation, and policy validation."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ingest.parser import format_utc, parse_utc
from ingest.profiles import AnchorPolicy, DatasetConfig, SourceProfile


@dataclass
class AnchorCandidate:
    """Discovered candidate time anchor for an event, retaining uncertainty bounds."""

    anchor_id: str
    event_id: str
    source_id: str
    case_id: str
    sequence_value: int | None
    local_time_naive: str | None
    trusted_utc: str
    skew_s: float | None
    skew_min_s: float | None
    skew_max_s: float | None
    validated: bool
    field_used: str
    delay_min_s: float = 0.0
    delay_max_s: float = 0.0


def _infer_iso_precision_s(raw_val: str) -> float:
    """Infer timestamp rounding granularity in seconds from an ISO-8601 string."""
    s = raw_val.strip()
    if "." in s:
        frac_part = s.split(".", 1)[1]
        digits = 0
        for ch in frac_part:
            if ch.isdigit():
                digits += 1
            else:
                break
        if digits > 0:
            return 10.0 ** (-digits)
    return 1.0


def discover_and_validate_anchors(
    conn: sqlite3.Connection,
    config: DatasetConfig,
    ingested_records: list[dict[str, Any]],
) -> list[AnchorCandidate]:
    """Discover candidate anchors strictly from declared YAML fields & approved correspondences."""
    policy: AnchorPolicy = config.anchor_policy
    profile_by_src: dict[str, SourceProfile] = {s.source_id: s for s in config.sources}
    rec_by_id: dict[str, dict[str, Any]] = {r["event_id"]: r for r in ingested_records}

    ev_rows = {
        row["event_id"]: dict(row)
        for row in conn.execute(
            "SELECT event_id, source_id, sequence_value, local_time_naive, normalized_utc, clock_status FROM events"
        ).fetchall()
    }
    norm_intervals: dict[str, list[tuple[datetime, datetime]]] = {}
    for row in conn.execute(
        "SELECT event_id, earliest_utc, latest_utc FROM event_intervals WHERE stage = 'normalized' ORDER BY candidate_id"
    ).fetchall():
        norm_intervals.setdefault(row["event_id"], []).append(
            (parse_utc(row["earliest_utc"]), parse_utc(row["latest_utc"]))
        )

    anchors: list[AnchorCandidate] = []
    anchor_counter = 0

    def _compute_skew_bounds(
        ev_id: str,
        ref_earliest: datetime,
        ref_latest: datetime,
        dmin: float,
        dmax: float,
    ) -> tuple[float | None, float | None, float | None]:
        ev_db = ev_rows[ev_id]
        ev_cands = norm_intervals.get(ev_id, [])
        if ev_db["clock_status"] == "conflicting" or ev_db["normalized_utc"] is None or len(ev_cands) != 1:
            return None, None, None
        local_e, local_l = ev_cands[0]
        # True event UTC lies in [ref_earliest - dmax, ref_latest - dmin)
        r_min = ref_earliest - timedelta(seconds=dmax)
        r_max = ref_latest - timedelta(seconds=dmin)
        # Offset delta = t_true - t_local satisfies r_min - local_l <= delta <= r_max - local_e
        skew_min = (r_min - local_l).total_seconds()
        skew_max = (r_max - local_e).total_seconds()
        delay_mid = (dmin + dmax) / 2.0
        trusted_mid = ref_earliest - timedelta(seconds=delay_mid)
        norm_dt = parse_utc(ev_db["normalized_utc"])
        skew_point = (trusted_mid - norm_dt).total_seconds()
        return skew_point, skew_min, skew_max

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
            raw_str = str(raw_val).strip()
            try:
                ref_dt = parse_utc(raw_str)
            except ValueError:
                continue

            is_approved = field_name in policy.approved_fields
            dmin, dmax = policy.approved_fields.get(field_name, (0.0, 0.0))
            ref_prec_s = _infer_iso_precision_s(raw_str)
            ref_earliest = ref_dt
            ref_latest = ref_dt + timedelta(seconds=ref_prec_s)

            delay_mid = (dmin + dmax) / 2.0
            trusted_dt = ref_dt - timedelta(seconds=delay_mid)

            skew_point, skew_min, skew_max = _compute_skew_bounds(ev_id, ref_earliest, ref_latest, dmin, dmax)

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
                    skew_s=skew_point,
                    skew_min_s=skew_min,
                    skew_max_s=skew_max,
                    validated=bool(is_approved and skew_point is not None),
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
        ref_cands = norm_intervals.get(corr.ref_event_id, [])
        if ref_db["clock_status"] == "conflicting" or ref_db["normalized_utc"] is None or len(ref_cands) != 1:
            continue

        ref_earliest, ref_latest = ref_cands[0]
        ref_dt = parse_utc(ref_db["normalized_utc"])
        delay_mid = (corr.delay_min_s + corr.delay_max_s) / 2.0
        trusted_dt = ref_dt - timedelta(seconds=delay_mid)

        skew_point, skew_min, skew_max = _compute_skew_bounds(
            corr.source_event_id, ref_earliest, ref_latest, corr.delay_min_s, corr.delay_max_s
        )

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
                skew_s=skew_point,
                skew_min_s=skew_min,
                skew_max_s=skew_max,
                validated=bool(skew_point is not None),
                field_used=f"correspondence:{corr.ref_event_id}",
                delay_min_s=corr.delay_min_s,
                delay_max_s=corr.delay_max_s,
            )
        )

    # Persist anchors table (frozen schema)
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


def summarize_anchor_provenance(conn: sqlite3.Connection) -> dict[str, Any]:
    """Summarize candidate, policy-validated, segment-inlier, and rejected-outlier anchor counts."""
    rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT a.anchor_id, a.event_id, a.validated, a.field_used, a.skew_s, e.clock_status, e.source_id
            FROM anchors a
            JOIN events e ON a.event_id = e.event_id
            ORDER BY a.anchor_id
            """
        ).fetchall()
    ]
    seg_texts = [
        dict(r)
        for r in conn.execute("SELECT segment_id, source_id, evidence_text FROM clock_segments").fetchall()
    ]
    rejected_outliers: list[dict[str, Any]] = []
    for st in seg_texts:
        txt = st["evidence_text"]
        if "rejected_outliers=[" in txt:
            part = txt.split("rejected_outliers=[", 1)[1].split("]", 1)[0].strip()
            if part:
                rejected_outliers.append({"segment_id": st["segment_id"], "source_id": st["source_id"], "details": part})

    candidate_count = len(rows)
    policy_validated_count = sum(1 for r in rows if r["validated"] == 1)
    policy_rejected_count = candidate_count - policy_validated_count
    inlier_event_ids = {r["event_id"] for r in rows if r["validated"] == 1 and r["clock_status"] == "anchor_verified"}
    # Identify rejected outliers explicitly logged in clock_segments.evidence_text
    rejected_outlier_ids: list[str] = []
    for note in rejected_outliers:
        for item in note["details"].split(";"):
            item = item.strip()
            if item:
                rejected_outlier_ids.append(item.split("(", 1)[0].strip())
    unassigned_validated = [
        r["anchor_id"] for r in rows
        if r["validated"] == 1 and r["event_id"] not in inlier_event_ids and r["anchor_id"] not in rejected_outlier_ids
    ]
    return {
        "candidate_anchors": candidate_count,
        "policy_validated_anchors": policy_validated_count,
        "policy_rejected_anchors": policy_rejected_count,
        "segment_estimation_inliers": sum(1 for r in rows if r["validated"] == 1 and r["event_id"] in inlier_event_ids),
        "rejected_outliers_count": len(rejected_outlier_ids),
        "rejected_outlier_anchor_ids": rejected_outlier_ids,
        "unassigned_validated_anchor_ids": unassigned_validated,
        "segment_rejection_notes": rejected_outliers,
    }
