"""M3 segment-aware clock correction with uncertainty propagation and provenance."""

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


@dataclass(frozen=True)
class _ClusterEvaluation:
    ok: bool
    offset_s: float
    offset_min_s: float
    offset_max_s: float
    inlier_event_ids: set[str]
    inlier_anchor_ids: set[str]
    rejected_outliers: list[tuple[AnchorCandidate, float]]  # (anchor, residual_s)
    spread_s: float
    uncertainty_mode: str


def _iqr(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    if len(values) == 2:
        return abs(values[1] - values[0])
    arr = np.asarray(values, dtype=float)
    q75, q25 = np.percentile(arr, [75, 25])
    return float(q75 - q25)


def _evaluate_anchor_cluster(
    cluster_anchors: list[AnchorCandidate],
    policy: AnchorPolicy,
) -> _ClusterEvaluation:
    """Validate anchor cluster consistency and derive offset + defensible uncertainty bounds.

    Uncertainty derivation:
    1. Deterministic intersection: intersect all inlier anchor offset intervals
       [skew_min_s, skew_max_s] (derived from local granularity, reference precision,
       and declared delay bounds). When non-empty, bounds are deterministic under those
       precision/delay assumptions.
    2. Empirical residual envelope fallback: when measurement jitter causes empty
       intersection, expand around the robust median by max(inlier_residual_max,
       median_anchor_halfwidth).
    """
    valid = [a for a in cluster_anchors if a.skew_s is not None]
    if len(valid) < policy.min_anchors_per_segment:
        return _ClusterEvaluation(False, 0.0, 0.0, 0.0, set(), set(), [], float("inf"), "insufficient")

    skews = [float(a.skew_s) for a in valid]
    if len(skews) == 2:
        spread = abs(skews[1] - skews[0])
        if spread > policy.max_anchor_iqr_s:
            return _ClusterEvaluation(False, 0.0, 0.0, 0.0, set(), set(), [], spread, "disagreement")
        inlier_idx = [0, 1]
        med_final = float(np.median(skews))
        rejected: list[tuple[AnchorCandidate, float]] = []
    else:
        med0 = float(np.median(skews))
        inlier_idx = [i for i, v in enumerate(skews) if abs(v - med0) <= policy.outlier_threshold_s]
        if len(inlier_idx) < policy.min_anchors_per_segment or len(inlier_idx) * 2 <= len(valid):
            return _ClusterEvaluation(False, 0.0, 0.0, 0.0, set(), set(), [], float("inf"), "insufficient_inliers")

        inlier_skews = [skews[i] for i in inlier_idx]
        med_final = float(np.median(inlier_skews))
        if len(inlier_skews) == 2:
            spread = abs(inlier_skews[1] - inlier_skews[0])
        else:
            spread = _iqr(inlier_skews)
            if any(abs(v - med_final) > policy.outlier_threshold_s for v in inlier_skews):
                return _ClusterEvaluation(False, 0.0, 0.0, 0.0, set(), set(), [], float("inf"), "disagreement")

        if spread > policy.max_anchor_iqr_s:
            return _ClusterEvaluation(False, 0.0, 0.0, 0.0, set(), set(), [], spread, "disagreement")

        inlier_set = set(inlier_idx)
        rejected = [
            (valid[i], abs(skews[i] - med_final))
            for i in range(len(valid))
            if i not in inlier_set
        ]

    inliers = [valid[i] for i in inlier_idx]
    inlier_ev_ids = {a.event_id for a in inliers}
    inlier_anc_ids = {a.anchor_id for a in inliers}

    # Derive defensible offset bounds [offset_min_s, offset_max_s]
    bounded_inliers = [a for a in inliers if a.skew_min_s is not None and a.skew_max_s is not None]
    if bounded_inliers:
        int_lo = max(float(a.skew_min_s) for a in bounded_inliers)
        int_hi = min(float(a.skew_max_s) for a in bounded_inliers)
        if int_lo <= int_hi:
            # Deterministic intersection of all inlier anchor precision + delay intervals
            offset_min_s = int_lo
            offset_max_s = int_hi
            # Keep representative offset inside deterministic intersection
            offset_s = min(max(med_final, offset_min_s), offset_max_s)
            mode = "deterministic_intersection"
        else:
            # Empirical residual + anchor precision fallback when jitter separates intervals
            hw_prec = float(np.median([(float(a.skew_max_s) - float(a.skew_min_s)) / 2.0 for a in bounded_inliers]))
            res_max = max(abs(float(a.skew_s) - med_final) for a in inliers)
            hw = max(hw_prec, res_max)
            offset_s = med_final
            offset_min_s = med_final - hw
            offset_max_s = med_final + hw
            mode = "empirical_residual_envelope"
    else:
        res_max = max(abs(float(a.skew_s) - med_final) for a in inliers)
        offset_s = med_final
        offset_min_s = med_final - res_max
        offset_max_s = med_final + res_max
        mode = "empirical_residual_envelope"

    return _ClusterEvaluation(
        ok=True,
        offset_s=offset_s,
        offset_min_s=offset_min_s,
        offset_max_s=offset_max_s,
        inlier_event_ids=inlier_ev_ids,
        inlier_anchor_ids=inlier_anc_ids,
        rejected_outliers=rejected,
        spread_s=spread,
        uncertainty_mode=mode,
    )


def _format_segment_evidence(prefix: str, ev_res: _ClusterEvaluation) -> str:
    rej_parts = [
        f"{anc.anchor_id}({anc.event_id}, field={anc.field_used}, skew={anc.skew_s:.2f}s, residual={res:.2f}s)"
        for anc, res in ev_res.rejected_outliers
    ]
    inlier_list = ",".join(sorted(ev_res.inlier_anchor_ids))
    rej_str = "; ".join(rej_parts)
    return (
        f"{prefix} uncertainty={ev_res.uncertainty_mode}[{ev_res.offset_min_s:.3f}s,{ev_res.offset_max_s:.3f}s]; "
        f"inliers=[{inlier_list}]; rejected_outliers=[{rej_str}]."
    )


def _apply_offset_to_event(
    conn: sqlite3.Connection,
    event_id: str,
    offset_s: float,
    offset_min_s: float,
    offset_max_s: float,
    segment_id: str,
    replace_final: bool = True,
    cand_suffix: str = "",
) -> tuple[str | None, str | None, str | None]:
    """Propagate clock offset and uncertainty [offset_min_s, offset_max_s] into stage='final'."""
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

    delta_min = timedelta(seconds=offset_min_s)
    delta_max = timedelta(seconds=offset_max_s)
    delta_pt = timedelta(seconds=offset_s)
    shifted_bounds: list[tuple[Any, Any]] = []
    for row in norm_rows:
        e_dt = parse_utc(row["earliest_utc"]) + delta_min
        l_dt = parse_utc(row["latest_utc"]) + delta_max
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
        best_utc = format_utc(parse_utc(ev_norm["normalized_utc"]) + delta_pt)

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


def _detect_sequence_inversions_raw(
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
                    INSERT OR IGNORE INTO flags (flag_id, flag_type, explanation, event_ids_json)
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


def _detect_sequence_inversions_corrected(
    conn: sqlite3.Connection,
    partition_events: list[dict[str, Any]],
    source_id: str,
) -> set[tuple[str, str]]:
    """Flag consecutive trusted-sequence events whose final candidate intervals cannot be ordered forward."""
    seq_evs = [e for e in partition_events if e["sequence_value"] is not None]
    if len(seq_evs) < 2:
        return set()

    final_by_ev: dict[str, list[tuple[Any, Any]]] = {}
    for ev in seq_evs:
        rows = conn.execute(
            "SELECT earliest_utc, latest_utc FROM event_intervals WHERE event_id = ? AND stage = 'final'",
            (ev["event_id"],),
        ).fetchall()
        if rows:
            final_by_ev[ev["event_id"]] = [(parse_utc(r["earliest_utc"]), parse_utc(r["latest_utc"])) for r in rows]

    inverted_pairs: set[tuple[str, str]] = set()
    prev_ev: dict[str, Any] | None = None
    for ev in seq_evs:
        eid = ev["event_id"]
        if eid not in final_by_ev:
            continue
        if prev_ev is not None:
            pid = prev_ev["event_id"]
            pcands = final_by_ev[pid]
            ccands = final_by_ev[eid]
            all_curr_strictly_before_prev = all(cl <= pe for _, cl in ccands for pe, _ in pcands)
            same_seg_backward = False
            if len(pcands) == 1 and len(ccands) == 1:
                p_row = conn.execute("SELECT segment_id, best_utc FROM events WHERE event_id = ?", (pid,)).fetchone()
                c_row = conn.execute("SELECT segment_id, best_utc FROM events WHERE event_id = ?", (eid,)).fetchone()
                if (
                    p_row and c_row
                    and p_row["segment_id"] is not None
                    and p_row["segment_id"] == c_row["segment_id"]
                    and p_row["best_utc"] is not None
                    and c_row["best_utc"] is not None
                ):
                    if parse_utc(c_row["best_utc"]) < parse_utc(p_row["best_utc"]):
                        same_seg_backward = True

            if all_curr_strictly_before_prev or same_seg_backward:
                pair = (pid, eid)
                inverted_pairs.add(pair)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO flags (flag_id, flag_type, explanation, event_ids_json)
                    VALUES (?, 'sequence_inversion', ?, ?)
                    """,
                    (
                        f"flag_seqinv_{pid}_{eid}",
                        (
                            f"Trusted sequence order in {source_id} ({prev_ev['sequence_value']} -> "
                            f"{ev['sequence_value']}) disagrees with corrected timestamps."
                        ),
                        json.dumps([pid, eid]),
                    ),
                )
        prev_ev = ev
    return inverted_pairs


@dataclass(frozen=True)
class _AnchorCluster:
    anchors: list[AnchorCandidate]
    eval_res: _ClusterEvaluation
    min_seq: int
    max_seq: int


def _step_cuts(groups, policy):
    """Cuts with independent, stable positions immediately on both sides.

    Compare adjacent non-overlapping windows. An overlapping median can
    halve a real step. Require a local discontinuity too, to avoid turning
    a slow ramp into a run of short constant periods.
    """
    w = max(2, policy.min_anchors_per_segment)
    limit = policy.max_anchor_iqr_s
    points = [float(np.median([a.skew_s for a in group])) for _, group in groups]
    cuts = []
    for k in range(w, len(points) - w + 1):
        if abs(points[k] - points[k-1]) <= limit:
            continue
        left, right = points[k-w:k], points[k:k+w]
        if (max(left) - min(left) <= limit and max(right) - min(right) <= limit
                and abs(float(np.median(left) - np.median(right))) > limit):
            cuts.append(k)
    return cuts


def _stable_partition(anchors, policy):
    groups = {}
    for a in anchors:
        groups.setdefault(a.sequence_value, []).append(a)
    ordered = sorted(groups.items())
    cuts = _step_cuts(ordered, policy)
    if not cuts:
        return None
    result = []
    start = 0
    for end in cuts + [len(ordered)]:
        if end - start < max(2, policy.min_anchors_per_segment):
            return None
        block = [a for _, group in ordered[start:end] for a in group]
        fit = _evaluate_anchor_cluster(block, policy)
        if not fit.ok or fit.rejected_outliers:
            return None
        if result and abs(fit.offset_s - result[-1].eval_res.offset_s) <= policy.max_anchor_iqr_s:
            return None
        result.append(_AnchorCluster(block, fit, ordered[start][0], ordered[end-1][0]))
        start = end
    return result


def _partition_anchors_dp(
    ordered_anchors: list[AnchorCandidate],
    policy: AnchorPolicy,
) -> list[_AnchorCluster] | None:
    """Deterministically partition ordered anchors into >= 2 locally consistent clusters."""
    seq_groups: list[tuple[int, list[AnchorCandidate]]] = []
    for anc in ordered_anchors:
        if anc.sequence_value is None or anc.skew_s is None:
            continue
        if seq_groups and seq_groups[-1][0] == anc.sequence_value:
            seq_groups[-1][1].append(anc)
        else:
            seq_groups.append((anc.sequence_value, [anc]))

    n_groups = len(seq_groups)
    if n_groups < 2:
        return None

    # For large anchor sequences (> 60 unique sequence positions), restrict DP cut indices
    # to local shift candidates where adjacent windows disagree, avoiding O(G^2) blowup.
    if n_groups > 60:
        w = max(2, policy.min_anchors_per_segment)
        cand_cuts: set[int] = {0, n_groups, *_step_cuts(seq_groups, policy)}
        win_meds = [
            float(np.median([float(a.skew_s) for _, grp in seq_groups[k : k + w] for a in grp if a.skew_s is not None]))
            for k in range(0, max(1, n_groups - w + 1))
        ]
        for k in range(len(win_meds) - 1):
            if (abs(win_meds[k + 1] - win_meds[k]) > policy.max_anchor_iqr_s
                    or (k + w < len(win_meds) and abs(win_meds[k+w] - win_meds[k]) > policy.max_anchor_iqr_s)):
                for off in range(k, min(n_groups, k + w + 2)):
                    cand_cuts.add(off)
        cut_indices = sorted(cand_cuts)
    else:
        cut_indices = list(range(n_groups + 1))

    dp: list[tuple[int, int, float, list[_AnchorCluster]] | None] = [None] * (n_groups + 1)
    dp[0] = (0, 0, 0.0, [])

    for j_pos, j in enumerate(cut_indices[1:], start=1):
        for i in cut_indices[:j_pos]:
            prev_state = dp[i]
            if prev_state is None:
                continue
            slice_anc = [a for _, grp in seq_groups[i:j] for a in grp]
            ev_res = _evaluate_anchor_cluster(slice_anc, policy)
            if not ev_res.ok:
                continue

            # Segment boundaries (first and last sequence positions) must be inliers,
            # otherwise a step-change at the boundary gets swallowed as an outlier.
            first_ids = {a.event_id for a in seq_groups[i][1]}
            last_ids = {a.event_id for a in seq_groups[j - 1][1]}
            if not (first_ids & ev_res.inlier_event_ids) or not (last_ids & ev_res.inlier_event_ids):
                continue

            prev_clusters = prev_state[3]
            if prev_clusters and abs(ev_res.offset_s - prev_clusters[-1].eval_res.offset_s) <= policy.max_anchor_iqr_s:
                continue

            cluster = _AnchorCluster(
                anchors=slice_anc,
                eval_res=ev_res,
                min_seq=seq_groups[i][0],
                max_seq=seq_groups[j - 1][0],
            )
            n_rejected = len(ev_res.rejected_outliers)
            cand_state = (
                prev_state[0] + 1 + n_rejected,
                prev_state[1] + 1,
                prev_state[2] + ev_res.spread_s,
                [*prev_clusters, cluster],
            )
            curr_best = dp[j]
            if curr_best is None or cand_state[:3] < curr_best[:3]:
                dp[j] = cand_state

    final_state = dp[n_groups]
    if final_state is None or len(final_state[3]) < 2:
        return None
    return final_state[3]


def _incompatible_anchor_groups(
    anchors: list[AnchorCandidate],
    policy: AnchorPolicy,
) -> list[_ClusterEvaluation]:
    """Return consistent anchor groups when a source shows two or more incompatible clocks.

    Anchors are split wherever sorted skews differ by more than max_anchor_iqr_s. A group
    only counts when it independently passes the normal cluster checks (at least
    min_anchors_per_segment anchors that agree). A lone bad anchor therefore never forms
    a group, and continuous drift (no gap) stays one cluster that fails as before.
    Returns [] unless at least two groups qualify.
    """
    ordered = sorted((a for a in anchors if a.skew_s is not None), key=lambda a: float(a.skew_s))
    clusters: list[list[AnchorCandidate]] = []
    for a in ordered:
        if clusters and float(a.skew_s) - float(clusters[-1][-1].skew_s) <= policy.max_anchor_iqr_s:
            clusters[-1].append(a)
        else:
            clusters.append([a])
    fits = [fit for fit in (_evaluate_anchor_cluster(c, policy) for c in clusters) if fit.ok]
    return fits if len(fits) >= 2 else []


def compute_clock_segments_and_correct(
    conn: sqlite3.Connection,
    config: DatasetConfig,
    ingested_records: list[dict[str, Any]],
    anchors: list[AnchorCandidate],
) -> set[tuple[str, str]]:
    """Build clock segments per source and apply uncertainty-propagated corrections.

    Model scope: piecewise-constant clock offsets; continuous linear clock drift
    is unsupported and leads to anchor disagreement / abstention.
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
                inv = _detect_sequence_inversions_raw(conn, ev_rows, sid)
                all_inverted_pairs.update(inv)
                inv_ids = {eid for pair in inv for eid in pair}
            else:
                inv_ids = set()

            for ev in ev_rows:
                if ev["event_id"] in inv_ids:
                    conn.execute(
                        "UPDATE events SET segment_id = ?, clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                        (seg_id, ev["event_id"]),
                    )
                else:
                    conn.execute(
                        "UPDATE events SET segment_id = ?, clock_status = ? WHERE event_id = ?",
                        (seg_id, ev["clock_status"], ev["event_id"]),
                    )
            continue

        # Never assign a corrected time to a pre-existing timezone conflict.
        ev_rows = [ev for ev in ev_rows if ev["clock_status"] != "conflicting"]
        # Case 2: Non-reference source WITHOUT trusted sequence -> NEVER segment
        if not profile.sequence_trusted:
            groups = _incompatible_anchor_groups(valid_anchors, policy)
            if groups:
                # Two or more substantial, incompatible clock groups and no trusted sequence:
                # an unanchored event cannot be assigned to a group. Keep every candidate
                # correction (interval = union) and never publish a point estimate for it.
                lo = min(g.offset_min_s for g in groups)
                hi = max(g.offset_max_s for g in groups)
                group_seg: list[str] = []
                for g in groups:
                    seg_counter += 1
                    gseg = f"seg_{sid}_{seg_counter:02d}"
                    group_seg.append(gseg)
                    gprefix = (
                        f"Incompatible anchor group offset {g.offset_s:.2f}s from "
                        f"{len(g.inlier_anchor_ids)} anchors (spread={g.spread_s:.2f}s); "
                        "no trusted sequence, so unanchored events cannot be assigned to a group;"
                    )
                    conn.execute(
                        """
                        INSERT INTO clock_segments (
                            segment_id, source_id, start_seq, end_seq, offset_s,
                            method, boundary_uncertain, evidence_text
                        ) VALUES (?, ?, NULL, NULL, ?, 'global_offset', 1, ?)
                        """,
                        (gseg, sid, g.offset_s, _format_segment_evidence(gprefix, g)),
                    )
                seg_counter += 1
                union_seg = f"seg_{sid}_{seg_counter:02d}"
                conn.execute(
                    """
                    INSERT INTO clock_segments (
                        segment_id, source_id, start_seq, end_seq, offset_s,
                        method, boundary_uncertain, evidence_text
                    ) VALUES (?, ?, NULL, NULL, ?, 'global_offset', 1, ?)
                    """,
                    (
                        union_seg, sid, None,
                        f"{len(groups)} separate candidates with outer limits [{lo:.3f}s,{hi:.3f}s] "
                        "applied to events without their own anchor; point estimate withheld.",
                    ),
                )
                conn.execute("UPDATE sources SET clock_state = 'unknown_clock_state' WHERE source_id = ?", (sid,))
                member: dict[str, set[int]] = {}
                for gi, g in enumerate(groups):
                    for eid in g.inlier_event_ids:
                        member.setdefault(eid, set()).add(gi)
                anchored_ids = {a.event_id for a in valid_anchors}
                for ev in ev_rows:
                    eid = ev["event_id"]
                    gis = member.get(eid, set())
                    if eid in anchored_ids and len(gis) != 1:
                        # Lone outlier anchor or an event whose anchors disagree about its group.
                        conn.execute("DELETE FROM event_intervals WHERE event_id = ? AND stage = 'final'", (eid,))
                        conn.execute(
                            """
                            UPDATE events
                            SET earliest_utc = NULL, latest_utc = NULL, best_utc = NULL,
                                time_basis = 'unknown', segment_id = NULL, clock_status = 'conflicting'
                            WHERE event_id = ?
                            """,
                            (eid,),
                        )
                        continue
                    if eid in anchored_ids:
                        gi = next(iter(gis))
                        g = groups[gi]
                        e_utc, l_utc, b_utc = _apply_offset_to_event(
                            conn, eid, g.offset_s, g.offset_min_s, g.offset_max_s, group_seg[gi]
                        )
                        c_status, seg_ref = "anchor_verified", group_seg[gi]
                    else:
                        # The envelope is only a summary. Store a separate final
                        # candidate for every (normalized alternative, offset group).
                        lows, highs = [], []
                        for gi, group in enumerate(groups):
                            start, end, _ = _apply_offset_to_event(
                                conn, eid, group.offset_s, group.offset_min_s, group.offset_max_s,
                                group_seg[gi], replace_final=(gi == 0), cand_suffix=f"_g{gi + 1}",
                            )
                            if start is not None and end is not None:
                                lows.append(parse_utc(start))
                                highs.append(parse_utc(end))
                        e_utc = format_utc(min(lows)) if lows else None
                        l_utc = format_utc(max(highs)) if highs else None
                        b_utc, c_status, seg_ref = None, "unknown_clock_period", union_seg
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
                        (e_utc, l_utc, b_utc, t_basis, seg_ref, c_status, eid),
                    )
                continue

            ev_res = _evaluate_anchor_cluster(valid_anchors, policy)
            if not ev_res.ok:
                conn.execute("UPDATE sources SET clock_state = 'unknown_clock_state' WHERE source_id = ?", (sid,))
                if len(valid_anchors) >= policy.min_anchors_per_segment:
                    conn.execute("UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE source_id = ?", (sid,))
                continue

            seg_counter += 1
            seg_id = f"seg_{sid}_{seg_counter:02d}"
            prefix = f"Single global offset ({ev_res.offset_s:.2f}s) from {len(ev_res.inlier_anchor_ids)} validated inlier anchors (spread={ev_res.spread_s:.2f}s);"
            conn.execute(
                """
                INSERT INTO clock_segments (
                    segment_id, source_id, start_seq, end_seq, offset_s,
                    method, boundary_uncertain, evidence_text
                ) VALUES (?, ?, NULL, NULL, ?, 'global_offset', 0, ?)
                """,
                (seg_id, sid, ev_res.offset_s, _format_segment_evidence(prefix, ev_res)),
            )
            conn.execute("UPDATE sources SET clock_state = 'single_offset' WHERE source_id = ?", (sid,))
            rejected_ev_ids = {anc.event_id for anc, _ in ev_res.rejected_outliers}
            for ev in ev_rows:
                eid = ev["event_id"]
                if eid in rejected_ev_ids:
                    # Untrusted-sequence source cannot prove a rejected outlier anchor belongs to this clock period
                    conn.execute("DELETE FROM event_intervals WHERE event_id = ? AND stage = 'final'", (eid,))
                    conn.execute(
                        """
                        UPDATE events
                        SET earliest_utc = NULL, latest_utc = NULL, best_utc = NULL,
                            time_basis = 'unknown', segment_id = NULL, clock_status = 'conflicting'
                        WHERE event_id = ?
                        """,
                        (eid,),
                    )
                    continue
                c_status = "anchor_verified" if eid in ev_res.inlier_event_ids else "single_source"
                e_utc, l_utc, b_utc = _apply_offset_to_event(
                    conn, eid, ev_res.offset_s, ev_res.offset_min_s, ev_res.offset_max_s, seg_id
                )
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
                    (e_utc, l_utc, b_utc, t_basis, seg_id, c_status, eid),
                )
            continue

        # Case 3: Non-reference source WITH trusted sequence
        seq_missing_evs = [ev for ev in ev_rows if ev["sequence_value"] is None]
        seq_present_evs = [ev for ev in ev_rows if ev["sequence_value"] is not None]
        for ev in seq_missing_evs:
            conn.execute("DELETE FROM event_intervals WHERE event_id = ? AND stage = 'final'", (ev["event_id"],))
            conn.execute(
                """
                UPDATE events
                SET earliest_utc = NULL, latest_utc = NULL, best_utc = NULL,
                    time_basis = 'unknown', segment_id = NULL, clock_status = 'unknown_clock_period'
                WHERE event_id = ?
                """,
                (ev["event_id"],),
            )

        tc_ids = _detect_time_change_events(seq_present_evs, rec_by_id, profile)
        for tc_id in sorted(tc_ids):
            conn.execute(
                """
                INSERT OR IGNORE INTO flags (flag_id, flag_type, explanation, event_ids_json)
                VALUES (?, 'time_change_event', ?, ?)
                """,
                (
                    f"flag_tce_{tc_id}",
                    f"Explicit clock-change event detected in {sid} ({tc_id}).",
                    json.dumps([tc_id]),
                ),
            )

        partitions: list[list[dict[str, Any]]] = []
        current_part: list[dict[str, Any]] = []
        for ev in seq_present_evs:
            if ev["event_id"] in tc_ids and current_part:
                partitions.append(current_part)
                current_part = [ev]
            else:
                current_part.append(ev)
        if current_part:
            partitions.append(current_part)

        anchors_by_ev: dict[str, list[AnchorCandidate]] = {}
        for a in valid_anchors:
            anchors_by_ev.setdefault(a.event_id, []).append(a)

        source_segments_created = 0
        any_unknown_part = False

        for part_evs in partitions:
            part_anchors = sorted(
                [a for ev in part_evs for a in anchors_by_ev.get(ev["event_id"], []) if a.sequence_value is not None],
                key=lambda a: a.sequence_value,
            )
            seqs = [e["sequence_value"] for e in part_evs]
            p_start, p_end = min(seqs), max(seqs)

            ev_res = _evaluate_anchor_cluster(part_anchors, policy)
            # A majority fit may discard a sustained shift as a run of outliers.
            # Require independent sequence positions, not two fields of one event.
            clusters = _stable_partition(part_anchors, policy)
            if clusters is None and ev_res.ok and ev_res.rejected_outliers:
                rejected = {a.sequence_value for a, _ in ev_res.rejected_outliers}
                accepted = {a.sequence_value for a in part_anchors if a.anchor_id in ev_res.inlier_anchor_ids}
                run_length = 0
                for pos in sorted(rejected | accepted):
                    run_length = run_length + 1 if pos in rejected - accepted else 0
                    if run_length >= max(2, policy.min_anchors_per_segment):
                        candidate = _partition_anchors_dp(part_anchors, policy)
                        if candidate:
                            cost = len(candidate) + sum(len(c.eval_res.rejected_outliers) for c in candidate)
                            if cost <= 1 + len(ev_res.rejected_outliers):
                                clusters = candidate
                        break
            if ev_res.ok and clusters is None:
                seg_counter += 1
                seg_id = f"seg_{sid}_{seg_counter:02d}"
                method = "time_change_event" if (len(partitions) > 1) else "global_offset"
                prefix = f"Offset {ev_res.offset_s:.2f}s over seq [{p_start},{p_end}] (spread={ev_res.spread_s:.2f}s);"
                conn.execute(
                    """
                    INSERT INTO clock_segments (
                        segment_id, source_id, start_seq, end_seq, offset_s,
                        method, boundary_uncertain, evidence_text
                    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (seg_id, sid, p_start, p_end, ev_res.offset_s, method, _format_segment_evidence(prefix, ev_res)),
                )
                source_segments_created += 1

                for ev in part_evs:
                    c_status = "anchor_verified" if ev["event_id"] in ev_res.inlier_event_ids else "single_source"
                    e_utc, l_utc, b_utc = _apply_offset_to_event(
                        conn, ev["event_id"], ev_res.offset_s, ev_res.offset_min_s, ev_res.offset_max_s, seg_id
                    )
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

                inv = _detect_sequence_inversions_corrected(conn, part_evs, sid)
                all_inverted_pairs.update(inv)
                for eid in {e for pair in inv for e in pair}:
                    conn.execute(
                        "UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                        (eid,),
                    )
                continue

            if clusters is None:
                clusters = _partition_anchors_dp(part_anchors, policy)
            if clusters is None:
                any_unknown_part = True
                if len(part_anchors) >= policy.min_anchors_per_segment:
                    for ev in part_evs:
                        conn.execute(
                            "UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                            (ev["event_id"],),
                        )
                inv = _detect_sequence_inversions_raw(conn, part_evs, sid)
                all_inverted_pairs.update(inv)
                for eid in {e for pair in inv for e in pair}:
                    conn.execute(
                        "UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                        (eid,),
                    )
                continue

            seg_ids: list[str] = []
            k_count = len(clusters)
            for idx, cl in enumerate(clusters):
                has_left_gap = idx > 0 and cl.min_seq > clusters[idx - 1].max_seq + 1
                has_right_gap = idx < k_count - 1 and clusters[idx + 1].min_seq > cl.max_seq + 1
                seg_start = p_start if idx == 0 else (clusters[idx - 1].max_seq + 1 if has_left_gap else cl.min_seq)
                seg_end = p_end if idx == k_count - 1 else (clusters[idx + 1].min_seq - 1 if has_right_gap else cl.max_seq)
                uncertain = 1 if (has_left_gap or has_right_gap) else 0

                seg_counter += 1
                seg_id = f"seg_{sid}_{seg_counter:02d}"
                seg_ids.append(seg_id)
                prefix = (
                    f"Anchor cluster {idx + 1}/{k_count} ({cl.eval_res.offset_s:.2f}s) "
                    f"anchored [{cl.min_seq}..{cl.max_seq}] segment [{seg_start}..{seg_end}];"
                )
                conn.execute(
                    """
                    INSERT INTO clock_segments (
                        segment_id, source_id, start_seq, end_seq, offset_s,
                        method, boundary_uncertain, evidence_text
                    ) VALUES (?, ?, ?, ?, ?, 'anchor_change', ?, ?)
                    """,
                    (seg_id, sid, seg_start, seg_end, cl.eval_res.offset_s, uncertain, _format_segment_evidence(prefix, cl.eval_res)),
                )
                source_segments_created += 1

            for ev in part_evs:
                s_val = ev["sequence_value"]
                eid = ev["event_id"]

                assigned_idx: int | None = None
                gap_pair: tuple[int, int] | None = None
                for idx, cl in enumerate(clusters):
                    core_lo = p_start if idx == 0 else cl.min_seq
                    core_hi = p_end if idx == k_count - 1 else cl.max_seq
                    if core_lo <= s_val <= core_hi:
                        assigned_idx = idx
                        break
                    if idx < k_count - 1 and cl.max_seq < s_val < clusters[idx + 1].min_seq:
                        gap_pair = (idx, idx + 1)
                        break

                if assigned_idx is not None:
                    cl = clusters[assigned_idx]
                    seg_id = seg_ids[assigned_idx]
                    c_status = "anchor_verified" if eid in cl.eval_res.inlier_event_ids else "single_source"
                    e_utc, l_utc, b_utc = _apply_offset_to_event(
                        conn, eid, cl.eval_res.offset_s, cl.eval_res.offset_min_s, cl.eval_res.offset_max_s, seg_id
                    )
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
                        (e_utc, l_utc, b_utc, t_basis, seg_id, c_status, eid),
                    )
                elif gap_pair is not None:
                    i_left, i_right = gap_pair
                    cl_l, cl_r = clusters[i_left], clusters[i_right]
                    e1, l1, _ = _apply_offset_to_event(
                        conn, eid, cl_l.eval_res.offset_s, cl_l.eval_res.offset_min_s, cl_l.eval_res.offset_max_s,
                        seg_ids[i_left], replace_final=True, cand_suffix=f"_s{i_left + 1}",
                    )
                    e2, l2, _ = _apply_offset_to_event(
                        conn, eid, cl_r.eval_res.offset_s, cl_r.eval_res.offset_min_s, cl_r.eval_res.offset_max_s,
                        seg_ids[i_right], replace_final=False, cand_suffix=f"_s{i_right + 1}",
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
                        (env_e, env_l, t_basis, eid),
                    )

            inv = _detect_sequence_inversions_corrected(conn, part_evs, sid)
            all_inverted_pairs.update(inv)
            for eid in {e for pair in inv for e in pair}:
                conn.execute(
                    "UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                    (eid,),
                )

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
