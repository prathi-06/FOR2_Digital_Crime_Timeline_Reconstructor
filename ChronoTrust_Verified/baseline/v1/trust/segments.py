"""M3 segment-aware clock correction using validated anchors and trusted sequence order."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import numpy as np

from ingest.parser import format_utc, parse_utc
from ingest.profiles import AnchorPolicy, DatasetConfig, SourceProfile
from trust.anchors import AnchorCandidate


@dataclass
class ClockSegment:
    """Inferred clock offset segment for a source."""

    segment_id: str
    source_id: str
    start_seq: int | None
    end_seq: int | None
    offset_s: float | None
    method: str
    boundary_uncertain: bool
    evidence_text: str


def _iqr(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    arr = np.asarray(values, dtype=float)
    q75, q25 = np.percentile(arr, [75, 25])
    return float(q75 - q25)


def _robust_median(values: list[float], outlier_threshold_s: float) -> tuple[float, list[int]]:
    """Return robust median offset and indices of inlier samples."""
    arr = np.asarray(values, dtype=float)
    med0 = float(np.median(arr))
    inlier_idx = [i for i, v in enumerate(values) if abs(v - med0) <= outlier_threshold_s]
    if not inlier_idx:
        return med0, list(range(len(values)))
    med_final = float(np.median([values[i] for i in inlier_idx]))
    return med_final, inlier_idx


def _apply_offset_to_event(
    conn: sqlite3.Connection,
    event_id: str,
    offset_s: float,
    segment_id: str,
    clock_status: str,
    replace_final: bool = True,
    cand_suffix: str = "",
) -> tuple[str | None, str | None, str | None]:
    """Shift normalized intervals of event_id by offset_s and store as stage='final'."""
    norm_rows = conn.execute(
        """
        SELECT candidate_id, earliest_utc, latest_utc
        FROM event_intervals
        WHERE event_id = ? AND stage = 'normalized'
        ORDER BY candidate_id
        """,
        (event_id,),
    ).fetchall()

    if not norm_rows:
        return None, None, None

    if replace_final:
        conn.execute("DELETE FROM event_intervals WHERE event_id = ? AND stage = 'final'", (event_id,))

    delta = timedelta(seconds=offset_s)
    shifted_bounds: list[tuple[Any, Any]] = []
    for row in norm_rows:
        e_dt = parse_utc(row["earliest_utc"]) + delta
        l_dt = parse_utc(row["latest_utc"]) + delta
        cand_id = f"{row['candidate_id']}{cand_suffix}"
        conn.execute(
            """
            INSERT INTO event_intervals (
                event_id, candidate_id, stage, earliest_utc, latest_utc, segment_id
            ) VALUES (?, ?, 'final', ?, ?, ?)
            """,
            (event_id, cand_id, format_utc(e_dt), format_utc(l_dt), segment_id),
        )
        shifted_bounds.append((e_dt, l_dt))

    ev_norm = conn.execute("SELECT normalized_utc FROM events WHERE event_id = ?", (event_id,)).fetchone()
    best_utc: str | None = None
    if len(shifted_bounds) == 1 and ev_norm and ev_norm["normalized_utc"] is not None:
        best_utc = format_utc(parse_utc(ev_norm["normalized_utc"]) + delta)

    env_e = format_utc(min(b[0] for b in shifted_bounds))
    env_l = format_utc(max(b[1] for b in shifted_bounds))
    return env_e, env_l, best_utc


def _detect_time_change_events(
    events: list[dict[str, Any]],
    rec_by_id: dict[str, dict[str, Any]],
    profile: SourceProfile,
) -> set[str]:
    """Identify explicit time-change events declared in the YAML profile."""
    if not profile.event_code_field or not profile.time_change_event_codes:
        return set()
    codes = set(profile.time_change_event_codes)
    found: set[str] = set()
    for ev in events:
        rec = rec_by_id[ev["event_id"]]
        code = rec["fields"].get(profile.event_code_field)
        if code is not None and str(code).strip() in codes:
            found.add(ev["event_id"])
    return found


def _detect_sequence_inversions(
    conn: sqlite3.Connection,
    partition_events: list[dict[str, Any]],
    source_id: str,
) -> set[tuple[str, str]]:
    """Flag consecutive trusted-sequence events where normalized UTC goes backwards."""
    inverted_pairs: set[tuple[str, str]] = set()
    prev_ev: dict[str, Any] | None = None
    for ev in partition_events:
        if ev["normalized_utc"] is None or ev["sequence_value"] is None:
            continue
        if prev_ev is not None:
            prev_dt = parse_utc(prev_ev["normalized_utc"])
            curr_dt = parse_utc(ev["normalized_utc"])
            if curr_dt < prev_dt:
                pair = (prev_ev["event_id"], ev["event_id"])
                inverted_pairs.add(pair)
                conn.execute(
                    """
                    INSERT INTO flags (flag_id, flag_type, explanation, event_ids_json)
                    VALUES (?, 'sequence_inversion', ?, ?)
                    """,
                    (
                        f"flag_seqinv_{prev_ev['event_id']}_{ev['event_id']}",
                        (
                            f"Trusted sequence order in {source_id} ({prev_ev['sequence_value']} -> "
                            f"{ev['sequence_value']}) disagrees with normalized timestamps "
                            f"({prev_ev['normalized_utc']} -> {ev['normalized_utc']})."
                        ),
                        json.dumps([prev_ev["event_id"], ev["event_id"]]),
                    ),
                )
        prev_ev = ev
    return inverted_pairs


def _try_anchor_shift_split(
    ordered_anchors: list[AnchorCandidate],
    policy: AnchorPolicy,
) -> tuple[int, list[AnchorCandidate], list[AnchorCandidate]] | None:
    """Detect a clean step shift between two locally consistent anchor clusters (no PELT)."""
    min_n = policy.min_anchors_per_segment
    if len(ordered_anchors) < 2 * min_n:
        return None

    best_split: tuple[int, list[AnchorCandidate], list[AnchorCandidate]] | None = None
    best_score = float("inf")

    for k in range(min_n, len(ordered_anchors) - min_n + 1):
        left = ordered_anchors[:k]
        right = ordered_anchors[k:]
        left_skews = [a.skew_s for a in left if a.skew_s is not None]
        right_skews = [a.skew_s for a in right if a.skew_s is not None]
        if len(left_skews) < min_n or len(right_skews) < min_n:
            continue
        l_iqr = _iqr(left_skews)
        r_iqr = _iqr(right_skews)
        if l_iqr <= policy.max_anchor_iqr_s and r_iqr <= policy.max_anchor_iqr_s:
            l_med, _ = _robust_median(left_skews, policy.outlier_threshold_s)
            r_med, _ = _robust_median(right_skews, policy.outlier_threshold_s)
            if abs(r_med - l_med) > policy.max_anchor_iqr_s:
                score = l_iqr + r_iqr
                if score < best_score:
                    best_score = score
                    best_split = (k, left, right)

    return best_split


def compute_clock_segments_and_correct(
    conn: sqlite3.Connection,
    config: DatasetConfig,
    ingested_records: list[dict[str, Any]],
    anchors: list[AnchorCandidate],
) -> set[tuple[str, str]]:
    """Build clock segments per source and apply defensible corrections.

    Returns a set of sequence-inverted event pairs `(prev_id, next_id)` so M4
    can abstain on affected contradictory sequence relationships.
    """
    policy = config.anchor_policy
    rec_by_id = {r["event_id"]: r for r in ingested_records}
    anchors_by_src: dict[str, list[AnchorCandidate]] = {}
    for a in anchors:
        if a.validated and a.skew_s is not None:
            anchors_by_src.setdefault(a.source_id, []).append(a)

    all_inverted_pairs: set[tuple[str, str]] = set()
    seg_counter = 0

    for profile in config.sources:
        sid = profile.source_id
        ev_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT event_id, source_id, sequence_value, normalized_utc, clock_status, time_basis
                FROM events
                WHERE source_id = ?
                ORDER BY COALESCE(sequence_value, 999999999), line_no
                """,
                (sid,),
            ).fetchall()
        ]
        valid_anchors = anchors_by_src.get(sid, [])

        # Case 1: Reference clock source
        if profile.reference_clock:
            seqs = [e["sequence_value"] for e in ev_rows if e["sequence_value"] is not None]
            seg_counter += 1
            seg_id = f"seg_{sid}_{seg_counter:02d}"
            conn.execute(
                """
                INSERT INTO clock_segments (
                    segment_id, source_id, start_seq, end_seq, offset_s,
                    method, boundary_uncertain, evidence_text
                ) VALUES (?, ?, ?, ?, ?, 'reference_clock', 0, ?)
                """,
                (
                    seg_id,
                    sid,
                    min(seqs) if seqs else None,
                    max(seqs) if seqs else None,
                    0.0,
                    f"Source '{sid}' declared as reference_clock.",
                ),
            )
            if profile.sequence_trusted:
                inv = _detect_sequence_inversions(conn, ev_rows, sid)
                all_inverted_pairs.update(inv)
                inv_ids = {eid for pair in inv for eid in pair}
            else:
                inv_ids = set()

            for ev in ev_rows:
                new_status = "conflicting" if ev["event_id"] in inv_ids else ev["clock_status"]
                conn.execute(
                    "UPDATE events SET segment_id = ?, clock_status = ? WHERE event_id = ?",
                    (seg_id, new_status, ev["event_id"]),
                )
            continue

        # Case 2: Non-reference source WITHOUT trusted sequence -> NEVER segment
        if not profile.sequence_trusted:
            if len(valid_anchors) < policy.min_anchors_per_segment:
                conn.execute(
                    "UPDATE sources SET clock_state = 'unknown_clock_state' WHERE source_id = ?",
                    (sid,),
                )
                continue

            skews = [a.skew_s for a in valid_anchors if a.skew_s is not None]
            iqr_val = _iqr(skews)
            if iqr_val > policy.max_anchor_iqr_s:
                # Conflicting anchors on untrusted-sequence source -> do not segment, abstain!
                conn.execute(
                    "UPDATE sources SET clock_state = 'unknown_clock_state' WHERE source_id = ?",
                    (sid,),
                )
                conn.execute(
                    "UPDATE events SET clock_status = 'conflicting' WHERE source_id = ?",
                    (sid,),
                )
                continue

            offset_s, inlier_idx = _robust_median(skews, policy.outlier_threshold_s)
            inlier_anchor_ids = {valid_anchors[i].event_id for i in inlier_idx}
            seg_counter += 1
            seg_id = f"seg_{sid}_{seg_counter:02d}"
            conn.execute(
                """
                INSERT INTO clock_segments (
                    segment_id, source_id, start_seq, end_seq, offset_s,
                    method, boundary_uncertain, evidence_text
                ) VALUES (?, ?, NULL, NULL, ?, 'global_offset', 0, ?)
                """,
                (
                    seg_id,
                    sid,
                    offset_s,
                    f"Single global median offset ({offset_s:.2f}s) from {len(inlier_idx)} validated anchors (IQR={iqr_val:.2f}s).",
                ),
            )
            conn.execute("UPDATE sources SET clock_state = 'single_offset' WHERE source_id = ?", (sid,))
            for ev in ev_rows:
                c_status = "anchor_verified" if ev["event_id"] in inlier_anchor_ids else "single_source"
                e_utc, l_utc, b_utc = _apply_offset_to_event(conn, ev["event_id"], offset_s, seg_id, c_status)
                t_basis = "corrected" if e_utc is not None else "unknown"
                if e_utc is None:
                    c_status = "unknown_clock_period"
                conn.execute(
                    """
                    UPDATE events
                    SET earliest_utc = ?, latest_utc = ?, best_utc = ?,
                        time_basis = ?, segment_id = ?, clock_status = ?
                    WHERE event_id = ?
                    """,
                    (e_utc, l_utc, b_utc, t_basis, seg_id, c_status, ev["event_id"]),
                )
            continue

        # Case 3: Non-reference source WITH trusted sequence
        tc_ids = _detect_time_change_events(ev_rows, rec_by_id, profile)
        for tc_id in sorted(tc_ids):
            conn.execute(
                """
                INSERT INTO flags (flag_id, flag_type, explanation, event_ids_json)
                VALUES (?, 'time_change_event', ?, ?)
                """,
                (
                    f"flag_tce_{tc_id}",
                    f"Explicit clock-change event detected in {sid} ({tc_id}).",
                    json.dumps([tc_id]),
                ),
            )

        # Partition ev_rows deterministically at explicit time-change events
        partitions: list[tuple[bool, list[dict[str, Any]]]] = []
        current_part: list[dict[str, Any]] = []
        started_by_tce = False
        for ev in ev_rows:
            if ev["event_id"] in tc_ids and current_part:
                partitions.append((started_by_tce, current_part))
                current_part = [ev]
                started_by_tce = True
            else:
                if ev["event_id"] in tc_ids:
                    started_by_tce = True
                current_part.append(ev)
        if current_part:
            partitions.append((started_by_tce, current_part))

        anchors_by_ev: dict[str, list[AnchorCandidate]] = {}
        for a in valid_anchors:
            anchors_by_ev.setdefault(a.event_id, []).append(a)

        source_segments_created = 0
        any_unknown_part = False

        for part_idx, (has_tce_boundary, part_evs) in enumerate(partitions):
            # Sequence-timestamp inversions inside this deterministic partition
            inv = _detect_sequence_inversions(conn, part_evs, sid)
            all_inverted_pairs.update(inv)
            inv_ids = {eid for pair in inv for eid in pair}

            part_anchors = sorted(
                [a for ev in part_evs for a in anchors_by_ev.get(ev["event_id"], []) if a.sequence_value is not None],
                key=lambda a: a.sequence_value,
            )

            if len(part_anchors) < policy.min_anchors_per_segment:
                any_unknown_part = True
                continue

            skews = [a.skew_s for a in part_anchors if a.skew_s is not None]
            iqr_val = _iqr(skews)
            seqs = [e["sequence_value"] for e in part_evs if e["sequence_value"] is not None]
            p_start, p_end = min(seqs), max(seqs)

            if iqr_val <= policy.max_anchor_iqr_s:
                offset_s, inlier_idx = _robust_median(skews, policy.outlier_threshold_s)
                inlier_anchor_ids = {part_anchors[i].event_id for i in inlier_idx}
                seg_counter += 1
                seg_id = f"seg_{sid}_{seg_counter:02d}"
                method = "time_change_event" if (len(partitions) > 1) else "global_offset"
                conn.execute(
                    """
                    INSERT INTO clock_segments (
                        segment_id, source_id, start_seq, end_seq, offset_s,
                        method, boundary_uncertain, evidence_text
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        seg_id,
                        sid,
                        p_start,
                        p_end,
                        offset_s,
                        method,
                        f"Offset {offset_s:.2f}s from {len(inlier_idx)} validated anchors over seq [{p_start}, {p_end}] (IQR={iqr_val:.2f}s).",
                    ),
                )
                source_segments_created += 1

                for ev in part_evs:
                    if ev["event_id"] in inv_ids:
                        conn.execute(
                            "UPDATE events SET segment_id = ?, clock_status = 'conflicting' WHERE event_id = ?",
                            (seg_id, ev["event_id"]),
                        )
                        continue
                    c_status = "anchor_verified" if ev["event_id"] in inlier_anchor_ids else "single_source"
                    e_utc, l_utc, b_utc = _apply_offset_to_event(conn, ev["event_id"], offset_s, seg_id, c_status)
                    t_basis = "corrected" if e_utc is not None else "unknown"
                    if e_utc is None:
                        c_status = "unknown_clock_period"
                    conn.execute(
                        """
                        UPDATE events
                        SET earliest_utc = ?, latest_utc = ?, best_utc = ?,
                            time_basis = ?, segment_id = ?, clock_status = ?
                        WHERE event_id = ?
                        """,
                        (e_utc, l_utc, b_utc, t_basis, seg_id, c_status, ev["event_id"]),
                    )
            else:
                # Check for an unlogged anchor shift between two consistent clusters
                split = _try_anchor_shift_split(part_anchors, policy)
                if split is None:
                    any_unknown_part = True
                    for ev in part_evs:
                        conn.execute(
                            "UPDATE events SET clock_status = 'conflicting' WHERE event_id = ?",
                            (ev["event_id"],),
                        )
                    continue

                _, left_anc, right_anc = split
                l_skews = [a.skew_s for a in left_anc if a.skew_s is not None]
                r_skews = [a.skew_s for a in right_anc if a.skew_s is not None]
                l_off, l_inliers = _robust_median(l_skews, policy.outlier_threshold_s)
                r_off, r_inliers = _robust_median(r_skews, policy.outlier_threshold_s)
                l_inlier_ids = {left_anc[i].event_id for i in l_inliers}
                r_inlier_ids = {right_anc[i].event_id for i in r_inliers}

                last_left_seq = max(a.sequence_value for a in left_anc if a.sequence_value is not None)
                first_right_seq = min(a.sequence_value for a in right_anc if a.sequence_value is not None)
                has_gap = first_right_seq > last_left_seq + 1

                # Segment 1 extends through uncertain gap up to first_right_seq - 1
                # Segment 2 starts at last_left_seq + 1 (overlapping on the uncertain zone!)
                seg1_end = first_right_seq - 1 if has_gap else last_left_seq
                seg2_start = last_left_seq + 1 if has_gap else first_right_seq

                seg_counter += 1
                seg1_id = f"seg_{sid}_{seg_counter:02d}"
                conn.execute(
                    """
                    INSERT INTO clock_segments (
                        segment_id, source_id, start_seq, end_seq, offset_s,
                        method, boundary_uncertain, evidence_text
                    ) VALUES (?, ?, ?, ?, ?, 'anchor_change', ?, ?)
                    """,
                    (
                        seg1_id,
                        sid,
                        p_start,
                        seg1_end,
                        l_off,
                        1 if has_gap else 0,
                        f"Pre-shift anchor cluster ({l_off:.2f}s) from seq {p_start}..{last_left_seq}; uncertain through {seg1_end}.",
                    ),
                )

                seg_counter += 1
                seg2_id = f"seg_{sid}_{seg_counter:02d}"
                conn.execute(
                    """
                    INSERT INTO clock_segments (
                        segment_id, source_id, start_seq, end_seq, offset_s,
                        method, boundary_uncertain, evidence_text
                    ) VALUES (?, ?, ?, ?, ?, 'anchor_change', ?, ?)
                    """,
                    (
                        seg2_id,
                        sid,
                        seg2_start,
                        p_end,
                        r_off,
                        1 if has_gap else 0,
                        f"Post-shift anchor cluster ({r_off:.2f}s) from seq {first_right_seq}..{p_end}; uncertain from {seg2_start}.",
                    ),
                )
                source_segments_created += 2

                for ev in part_evs:
                    s_val = ev["sequence_value"]
                    if s_val is None:
                        continue
                    if s_val <= last_left_seq:
                        c_status = "anchor_verified" if ev["event_id"] in l_inlier_ids else "single_source"
                        e_utc, l_utc, b_utc = _apply_offset_to_event(conn, ev["event_id"], l_off, seg1_id, c_status)
                        t_basis = "corrected" if e_utc is not None else "unknown"
                        if e_utc is None:
                            c_status = "unknown_clock_period"
                        conn.execute(
                            """
                            UPDATE events
                            SET earliest_utc = ?, latest_utc = ?, best_utc = ?,
                                time_basis = ?, segment_id = ?, clock_status = ?
                            WHERE event_id = ?
                            """,
                            (e_utc, l_utc, b_utc, t_basis, seg1_id, c_status, ev["event_id"]),
                        )
                    elif s_val >= first_right_seq:
                        c_status = "anchor_verified" if ev["event_id"] in r_inlier_ids else "single_source"
                        e_utc, l_utc, b_utc = _apply_offset_to_event(conn, ev["event_id"], r_off, seg2_id, c_status)
                        t_basis = "corrected" if e_utc is not None else "unknown"
                        if e_utc is None:
                            c_status = "unknown_clock_period"
                        conn.execute(
                            """
                            UPDATE events
                            SET earliest_utc = ?, latest_utc = ?, best_utc = ?,
                                time_basis = ?, segment_id = ?, clock_status = ?
                            WHERE event_id = ?
                            """,
                            (e_utc, l_utc, b_utc, t_basis, seg2_id, c_status, ev["event_id"]),
                        )
                    else:
                        # Uncertain boundary zone: keep BOTH candidate intervals separately!
                        e1, l1, _ = _apply_offset_to_event(
                            conn, ev["event_id"], l_off, seg1_id, "unknown_clock_period",
                            replace_final=True, cand_suffix="_s1",
                        )
                        e2, l2, _ = _apply_offset_to_event(
                            conn, ev["event_id"], r_off, seg2_id, "unknown_clock_period",
                            replace_final=False, cand_suffix="_s2",
                        )
                        if e1 is not None and e2 is not None:
                            env_e = format_utc(min(parse_utc(e1), parse_utc(e2)))
                            env_l = format_utc(max(parse_utc(l1), parse_utc(l2)))
                            t_basis = "corrected"
                        else:
                            env_e, env_l, t_basis = None, None, "unknown"
                        conn.execute(
                            """
                            UPDATE events
                            SET earliest_utc = ?, latest_utc = ?, best_utc = NULL,
                                time_basis = ?, segment_id = NULL, clock_status = 'unknown_clock_period'
                            WHERE event_id = ?
                            """,
                            (env_e, env_l, t_basis, ev["event_id"]),
                        )

        # Update source.clock_state
        if source_segments_created >= 2:
            c_state = "segmented"
        elif source_segments_created == 1 and not any_unknown_part:
            c_state = "single_offset"
        elif source_segments_created == 1:
            c_state = "segmented"
        else:
            c_state = "unknown_clock_state"
        conn.execute("UPDATE sources SET clock_state = ? WHERE source_id = ?", (c_state, sid))

    return all_inverted_pairs
