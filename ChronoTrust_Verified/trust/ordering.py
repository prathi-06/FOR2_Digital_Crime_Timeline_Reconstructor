"""M4 partial-order event reconstruction, unknown-time bounding, and contradiction detection."""

from __future__ import annotations

import json
import sqlite3
from bisect import bisect_left
from datetime import datetime, timedelta
from typing import Any

import networkx as nx

from ingest.parser import format_utc, parse_utc
from ingest.profiles import DatasetConfig, SourceProfile


def _load_final_intervals(conn: sqlite3.Connection) -> dict[str, list[tuple[datetime, datetime]]]:
    """Load final half-open candidate intervals [earliest, latest) keyed by event_id."""
    intervals: dict[str, list[tuple[datetime, datetime]]] = {}
    rows = conn.execute(
        """
        SELECT event_id, earliest_utc, latest_utc
        FROM event_intervals
        WHERE stage = 'final'
        ORDER BY event_id, candidate_id
        """
    ).fetchall()
    for r in rows:
        intervals.setdefault(r["event_id"], []).append(
            (parse_utc(r["earliest_utc"]), parse_utc(r["latest_utc"]))
        )
    return intervals


def _all_candidates_before(
    cands_a: list[tuple[datetime, datetime]],
    cands_b: list[tuple[datetime, datetime]],
) -> bool:
    """Return True iff every half-open candidate [e_a, l_a) of A is wholly before every [e_b, l_b) of B."""
    if not cands_a or not cands_b:
        return False
    return all(la <= eb for _, la in cands_a for eb, _ in cands_b)


def _insert_edge(
    conn: sqlite3.Connection,
    src_event: str,
    dst_event: str,
    edge_type: str,
    reason: str,
) -> None:
    conn.execute(
        """
        INSERT OR IGNORE INTO edges (src_event, dst_event, edge_type, reason)
        VALUES (?, ?, ?, ?)
        """,
        (src_event, dst_event, edge_type, reason),
    )


def reconstruct_partial_order(
    conn: sqlite3.Connection,
    config: DatasetConfig,
    ingested_records: list[dict[str, Any]],
    inverted_pairs: set[tuple[str, str]],
) -> None:
    """Build per-case association and partial-order graphs, bound unknown events, and flag cycles/conflicts."""
    profile_by_src: dict[str, SourceProfile] = {s.source_id: s for s in config.sources}
    rec_by_id: dict[str, dict[str, Any]] = {r["event_id"]: r for r in ingested_records}

    # Load all events grouped by case_id (strictly no cross-case edges)
    events_by_id: dict[str, dict[str, Any]] = {}
    cases_events: dict[str, list[dict[str, Any]]] = {}
    rows = conn.execute(
        """
        SELECT e.*, s.case_id, s.sequence_trusted
        FROM events e
        JOIN sources s ON e.source_id = s.source_id
        ORDER BY s.case_id, e.source_id, COALESCE(e.sequence_value, 999999999), e.line_no
        """
    ).fetchall()
    for r in rows:
        d = dict(r)
        events_by_id[d["event_id"]] = d
        cases_events.setdefault(d["case_id"], []).append(d)

    intervals_by_ev = _load_final_intervals(conn)
    inverted_undirected = {frozenset(p) for p in inverted_pairs}

    for case_id, case_evs in cases_events.items():
        # ------------------------------------------------------------------
        # 1. Association edges (strictly separate from order; same case only)
        # ------------------------------------------------------------------
        by_req: dict[str, list[dict[str, Any]]] = {}
        by_sess: dict[str, list[dict[str, Any]]] = {}
        for ev in case_evs:
            entities = json.loads(ev["entities_json"])
            req_id = entities.get("request_id")
            sess_id = entities.get("session")
            if req_id:
                by_req.setdefault(req_id, []).append(ev)
            if sess_id:
                by_sess.setdefault(sess_id, []).append(ev)

        for req_id, grp in by_req.items():
            for i in range(len(grp)):
                for j in range(i + 1, len(grp)):
                    u, v = grp[i]["event_id"], grp[j]["event_id"]
                    _insert_edge(conn, u, v, "association", f"shared_request_id:{req_id}")

        for sess_id, grp in by_sess.items():
            for i in range(len(grp) - 1):
                u, v = grp[i]["event_id"], grp[i + 1]["event_id"]
                _insert_edge(conn, u, v, "association", f"shared_session:{sess_id}")

        # ------------------------------------------------------------------
        # 2. Collect candidate directed order evidence within case_id
        # ------------------------------------------------------------------
        G_order = nx.DiGraph()
        for ev in case_evs:
            G_order.add_node(ev["event_id"])

        def _add_order_candidate(u: str, v: str, reason: str) -> None:
            if u == v:
                return
            if G_order.has_edge(u, v):
                existing = G_order[u][v]["reason"]
                if reason not in existing:
                    G_order[u][v]["reason"] = f"{existing}; {reason}"
            else:
                G_order.add_edge(u, v, reason=reason)

        # 2a. Trusted sequence constraints (skip sequence_inversion pairs)
        by_source: dict[str, list[dict[str, Any]]] = {}
        for ev in case_evs:
            by_source.setdefault(ev["source_id"], []).append(ev)

        for sid, sev_list in by_source.items():
            prof = profile_by_src[sid]
            if not prof.sequence_trusted:
                continue
            seq_evs = sorted(
                [e for e in sev_list if e["sequence_value"] is not None],
                key=lambda e: e["sequence_value"],
            )
            for i in range(len(seq_evs) - 1):
                u, v = seq_evs[i]["event_id"], seq_evs[i + 1]["event_id"]
                if frozenset((u, v)) in inverted_undirected:
                    continue
                _add_order_candidate(u, v, f"trusted_sequence:{sid}")

        # 2b. Request-response constraints (and impossible req-resp detection)
        impossible_pairs: set[frozenset[str]] = set()
        for req_id, grp in by_req.items():
            reqs: list[dict[str, Any]] = []
            resps: list[dict[str, Any]] = []
            for ev in grp:
                prof = profile_by_src[ev["source_id"]]
                if not prof.role_field:
                    continue
                role_val = str(rec_by_id[ev["event_id"]]["fields"].get(prof.role_field) or "").strip().lower()
                if role_val == "request":
                    reqs.append(ev)
                elif role_val == "response":
                    resps.append(ev)

            for q in reqs:
                for r in resps:
                    qid, rid = q["event_id"], r["event_id"]
                    qcands = intervals_by_ev.get(qid, [])
                    rcands = intervals_by_ev.get(rid, [])
                    q_ok = q["time_basis"] in ("explicit", "corrected") and q["clock_status"] != "conflicting"
                    r_ok = r["time_basis"] in ("explicit", "corrected") and r["clock_status"] != "conflicting"

                    if q_ok and r_ok and _all_candidates_before(rcands, qcands):
                        # Impossible: response wholly precedes request!
                        impossible_pairs.add(frozenset((qid, rid)))
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO flags (flag_id, flag_type, explanation, event_ids_json)
                            VALUES (?, 'impossible_order', ?, ?)
                            """,
                            (
                                f"flag_imp_{qid}_{rid}",
                                f"Response '{rid}' precedes request '{qid}' for request_id '{req_id}'.",
                                json.dumps(sorted([qid, rid])),
                            ),
                        )
                        for eid in (qid, rid):
                            conn.execute(
                                "UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                                (eid,),
                            )
                            events_by_id[eid]["clock_status"] = "conflicting"
                            events_by_id[eid]["best_utc"] = None
                    else:
                        _add_order_candidate(qid, rid, f"request_response:{req_id}")

        # Helper to build interval-precedence Hasse diagram over non-conflicting comparable events
        # Uses O(M log M + |E_hasse|) sweep-line pruning instead of O(M^2) pairs + O(M^3) transitive_reduction.
        def _build_interval_tr() -> nx.DiGraph:
            comparable_evs = [
                ev for ev in case_evs
                if ev["time_basis"] in ("explicit", "corrected")
                and ev["clock_status"] != "conflicting"
                and intervals_by_ev.get(ev["event_id"])
            ]
            g_int = nx.DiGraph()
            if not comparable_evs:
                return g_int
            for ev in comparable_evs:
                g_int.add_node(ev["event_id"])

            skip_pairs = inverted_undirected | impossible_pairs
            # A witness with a blocked successor cannot justify early termination.
            id_set = set(g_int)
            blocked_witnesses = {i for pair in skip_pairs if pair <= id_set for i in pair}
            spans = []
            for ev in comparable_evs:
                eid = ev["event_id"]
                cands = intervals_by_ev[eid]
                lo = min(c[0] for c in cands)
                hi = max(c[1] for c in cands)
                spans.append((lo, hi, eid))

            spans.sort(key=lambda x: (x[0], x[1], x[2]))
            lo_keys = [s[0] for s in spans]
            n_sp = len(spans)

            for idx, (_, u_hi, u_id) in enumerate(spans):
                k0 = bisect_left(lo_keys, u_hi)
                if k0 >= n_sp:
                    continue
                min_valid_hi: datetime | None = None
                witness_id: str | None = None
                for k in range(k0, n_sp):
                    v_lo, v_hi, v_id = spans[k]
                    if v_id == u_id:
                        continue
                    if (
                        min_valid_hi is not None
                        and v_lo >= min_valid_hi
                    ):
                        if witness_id not in blocked_witnesses:
                            break
                        if frozenset((witness_id, v_id)) not in skip_pairs:
                            continue
                    if skip_pairs and frozenset((u_id, v_id)) in skip_pairs:
                        continue
                    g_int.add_edge(u_id, v_id)
                    if min_valid_hi is None or v_hi < min_valid_hi:
                        min_valid_hi = v_hi
                        witness_id = v_id
            return g_int

        # 2c. Initial interval precedence for cycle detection
        G_base = G_order.copy()
        for u, v in _build_interval_tr().edges():
            _add_order_candidate(u, v, "interval_precedence")

        # ------------------------------------------------------------------
        # 3. Detect directed order cycles (do not silently drop evidence; flag & abstain)
        # ------------------------------------------------------------------
        cycle_node_sets: list[set[str]] = []
        for scc in nx.strongly_connected_components(G_order):
            if len(scc) >= 2:
                cycle_node_sets.append(set(scc))
                sorted_nodes = sorted(scc)
                conn.execute(
                    """
                    INSERT OR IGNORE INTO flags (flag_id, flag_type, explanation, event_ids_json)
                    VALUES (?, 'order_cycle', ?, ?)
                    """,
                    (
                        f"flag_cycle_{'_'.join(sorted_nodes[:4])}_{len(sorted_nodes)}",
                        f"Directed temporal order cycle detected among events: {', '.join(sorted_nodes)}.",
                        json.dumps(sorted_nodes),
                    ),
                )
                for eid in sorted_nodes:
                    conn.execute(
                        "UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?",
                        (eid,),
                    )
                    events_by_id[eid]["clock_status"] = "conflicting"
                    events_by_id[eid]["best_utc"] = None

        # Rebuild G_order with clean interval_precedence excluding conflicting/cycle events
        if cycle_node_sets:
            G_order = G_base
            for u, v in _build_interval_tr().edges():
                _add_order_candidate(u, v, "interval_precedence")

        # ------------------------------------------------------------------
        # 4. Bound unknown-timestamp events using O(V + E) topological ancestor/descendant DP
        # ------------------------------------------------------------------
        all_cycle_nodes = {nid for scc in cycle_node_sets for nid in scc}
        g_dag = nx.DiGraph()
        g_dag.add_nodes_from(G_order.nodes())
        for u, v in G_order.edges():
            # Never propagate or assert a path through quarantined evidence.
            if events_by_id[u]["clock_status"] == "conflicting" or events_by_id[v]["clock_status"] == "conflicting":
                continue
            if frozenset((u, v)) in impossible_pairs or frozenset((u, v)) in inverted_undirected:
                continue
            g_dag.add_edge(u, v)

        topo_order = list(nx.topological_sort(g_dag))
        anc_lower: dict[str, datetime | None] = {nid: None for nid in topo_order}
        desc_upper: dict[str, datetime | None] = {nid: None for nid in topo_order}

        for nid in topo_order:
            own_lo = (
                min(c[0] for c in intervals_by_ev[nid])
                if (nid not in all_cycle_nodes and events_by_id[nid]["clock_status"] != "conflicting" and intervals_by_ev.get(nid))
                else None
            )
            best_lo = own_lo
            for p in g_dag.predecessors(nid):
                plo = anc_lower[p]
                if plo is not None and (best_lo is None or plo > best_lo):
                    best_lo = plo
            anc_lower[nid] = best_lo

        for nid in reversed(topo_order):
            own_hi = (
                max(c[1] for c in intervals_by_ev[nid])
                if (nid not in all_cycle_nodes and events_by_id[nid]["clock_status"] != "conflicting" and intervals_by_ev.get(nid))
                else None
            )
            best_hi = own_hi
            for s in g_dag.successors(nid):
                shi = desc_upper[s]
                if shi is not None and (best_hi is None or shi < best_hi):
                    best_hi = shi
            desc_upper[nid] = best_hi

        for ev in case_evs:
            eid = ev["event_id"]
            if ev["time_basis"] != "unknown" or ev["clock_status"] == "conflicting" or eid in all_cycle_nodes:
                continue

            pred_lows = [anc_lower[p] for p in g_dag.predecessors(eid) if anc_lower[p] is not None]
            succ_highs = [desc_upper[s] for s in g_dag.successors(eid) if desc_upper[s] is not None]
            if not pred_lows or not succ_highs:
                continue

            lower = max(pred_lows)
            upper = min(succ_highs)

            if lower < upper:
                e_str, l_str = format_utc(lower), format_utc(upper)
                conn.execute(
                    """
                    UPDATE events
                    SET earliest_utc = ?, latest_utc = ?, best_utc = NULL,
                        time_basis = 'bounded', clock_status = 'single_source'
                    WHERE event_id = ?
                    """,
                    (e_str, l_str, eid),
                )
                conn.execute(
                    """
                    INSERT OR REPLACE INTO event_intervals (
                        event_id, candidate_id, stage, earliest_utc, latest_utc, segment_id
                    ) VALUES (?, 'b1', 'final', ?, ?, ?)
                    """,
                    (eid, e_str, l_str, ev["segment_id"]),
                )
                events_by_id[eid]["time_basis"] = "bounded"
                events_by_id[eid]["clock_status"] = "single_source"
                intervals_by_ev[eid] = [(lower, upper)]
            else:
                conf_ids = sorted({eid, *g_dag.predecessors(eid), *g_dag.successors(eid)})
                conn.execute(
                    """
                    INSERT OR IGNORE INTO flags (flag_id, flag_type, explanation, event_ids_json)
                    VALUES (?, 'impossible_order', ?, ?)
                    """,
                    (
                        f"flag_bounds_{eid}",
                        f"Incompatible temporal bounds for '{eid}': lower {format_utc(lower)} >= upper {format_utc(upper)}.",
                        json.dumps(conf_ids),
                    ),
                )
                conn.execute("UPDATE events SET clock_status = 'conflicting', best_utc = NULL WHERE event_id = ?", (eid,))
                events_by_id[eid]["clock_status"] = "conflicting"
                events_by_id[eid]["best_utc"] = None

        # ------------------------------------------------------------------
        # 5. Persist supported acyclic order edges (abstain within cycle SCCs)
        # ------------------------------------------------------------------
        for u, v, data in G_order.edges(data=True):
            # Keep observed sequence constraints for the inspector. Scoring
            # and bound propagation separately exclude conflicting endpoints.
            if any(u in scc and v in scc for scc in cycle_node_sets):
                continue
            if frozenset((u, v)) in impossible_pairs or frozenset((u, v)) in inverted_undirected:
                continue
            _insert_edge(conn, u, v, "order", data["reason"])

        # ------------------------------------------------------------------
        # 6. Upgrade cross-source corroborated events
        # ------------------------------------------------------------------
        for req_id, grp in by_req.items():
            sources_in_req = {e["source_id"] for e in grp}
            if len(sources_in_req) < 2:
                continue
            for ev in grp:
                eid = ev["event_id"]
                curr = events_by_id[eid]
                if curr["clock_status"] == "single_source" and curr["time_basis"] in ("explicit", "corrected"):
                    conn.execute(
                        "UPDATE events SET clock_status = 'corroborated' WHERE event_id = ?",
                        (eid,),
                    )
                    events_by_id[eid]["clock_status"] = "corroborated"
