"""M4 partial-order event reconstruction, unknown-time bounding, and contradiction detection."""

from __future__ import annotations

import json
import sqlite3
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
        def _build_interval_tr() -> nx.DiGraph:
            comparable_evs = [
                ev for ev in case_evs
                if ev["time_basis"] in ("explicit", "corrected")
                and ev["clock_status"] != "conflicting"
                and intervals_by_ev.get(ev["event_id"])
            ]
            g_int = nx.DiGraph()
            for ev in comparable_evs:
                g_int.add_node(ev["event_id"])
            for i in range(len(comparable_evs)):
                u = comparable_evs[i]["event_id"]
                ucands = intervals_by_ev[u]
                for j in range(len(comparable_evs)):
                    if i == j:
                        continue
                    v = comparable_evs[j]["event_id"]
                    if frozenset((u, v)) in inverted_undirected or frozenset((u, v)) in impossible_pairs:
                        continue
                    vcands = intervals_by_ev[v]
                    if _all_candidates_before(ucands, vcands):
                        g_int.add_edge(u, v)
            return nx.transitive_reduction(g_int) if g_int.number_of_edges() > 0 else g_int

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
        # 4. Bound unknown-timestamp events using transitive ancestors/descendants
        # ------------------------------------------------------------------
        all_cycle_nodes = {nid for scc in cycle_node_sets for nid in scc}
        for ev in case_evs:
            eid = ev["event_id"]
            if ev["time_basis"] != "unknown" or ev["clock_status"] == "conflicting" or eid in all_cycle_nodes:
                continue

            # Transitive ancestors and descendants with defensible bounds
            ancestors = [
                p for p in nx.ancestors(G_order, eid)
                if p not in all_cycle_nodes
                and events_by_id[p]["clock_status"] != "conflicting"
                and intervals_by_ev.get(p)
            ]
            descendants = [
                s for s in nx.descendants(G_order, eid)
                if s not in all_cycle_nodes
                and events_by_id[s]["clock_status"] != "conflicting"
                and intervals_by_ev.get(s)
            ]
            if not ancestors or not descendants:
                continue

            lower = max(min(c[0] for c in intervals_by_ev[p]) for p in ancestors)
            upper = min(max(c[1] for c in intervals_by_ev[s]) for s in descendants)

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
                # Incompatible bounds -> flag impossible_order
                conf_ids = sorted({eid, *ancestors, *descendants})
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
