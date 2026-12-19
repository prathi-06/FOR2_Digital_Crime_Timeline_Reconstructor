"""Ordering predictors. No ground truth is passed to any predictor."""

from collections import defaultdict
from datetime import timedelta
from math import isfinite
from statistics import median

import networkx as nx

from .records import flag_ids, utc, wall

METHODS = ("naive_raw_sort", "utc_flat_sort", "global_skew", "chronotrust")


def number(v):
    return isinstance(v, (float, int)) and isfinite(v)


def offsets(db):
    by_source = defaultdict(list)
    for a in db.anchors:
        if a.get("validated") != 1:
            continue
        event = db.events[a["event_id"]]
        norm = utc(event.get("normalized_utc"))
        trusted = utc(a.get("trusted_utc"))
        correction = (
            (trusted - norm).total_seconds() if trusted and norm else a.get("skew_s")
        )
        if number(correction):
            by_source[event["source_id"]].append(correction)
    return {s: median(values) for s, values in by_source.items()}


def sort_values(db, method, corrections):
    values = {}
    for i, e in db.events.items():
        if method == "naive_raw_sort":
            raw = e.get("raw_timestamp")
            # Use parsing only to establish support, never as the sort key.
            if (
                isinstance(raw, str)
                and raw.strip()
                and (wall(raw) or wall(e.get("local_time_naive")))
            ):
                values[i] = raw
            continue
        t = utc(e.get("normalized_utc"))
        if t is None:
            continue
        if method == "global_skew":
            if e["source_id"] not in corrections:
                continue
            try:
                t += timedelta(seconds=corrections[e["source_id"]])
            except OverflowError:
                continue
        values[i] = t
    return values


def _constraint_graph(db, ids, blocked):
    """A chain of time cuts encodes all strict interval precedences in linear space."""
    graph = nx.DiGraph()
    graph.add_nodes_from(ids)
    cuts = set()
    for i in ids:
        spans = db.spans(i)
        if spans:
            # All alternatives must agree. A gap is never rendered as evidence.
            lo = min(s[0] for s in spans)
            hi = max(s[1] for s in spans)
            cuts.update((lo, hi))
            graph.add_edge(lo, i)
            graph.add_edge(i, hi)
    points = sorted(cuts)
    graph.add_edges_from(zip(points, points[1:], strict=False))
    for e in db.edges:
        a, b = e["src_event"], e["dst_event"]
        if e["edge_type"] == "order" and a in ids and b in ids and b not in blocked[a]:
            graph.add_edge(a, b)
    return graph


def partial_order(db, ids):
    """One case at a time. Remove contradictory events before deriving paths."""
    ids = set(ids)
    if len({db.cases[i] for i in ids}) > 1:
        raise ValueError("Mixed case comparison")
    unsafe = {i for i in ids if db.events[i].get("clock_status") == "conflicting"}
    blocked = defaultdict(set)
    for f in db.flags:
        affected = set(flag_ids(f)) & ids
        if f.get("flag_type") in ("order_cycle", "impossible_order"):
            unsafe.update(affected)
        elif f.get("flag_type") in ("sequence_inversion", "timezone_mismatch"):
            for i in affected:
                blocked[i].update(affected)
    graph = _constraint_graph(db, ids - unsafe, blocked)
    cycles = set()
    for group in nx.strongly_connected_components(graph):
        if len(group) > 1 or any(graph.has_edge(i, i) for i in group):
            cycles.update(ids.intersection(group))
    if cycles:
        graph = _constraint_graph(db, ids - unsafe - cycles, blocked)
    return graph, blocked


def _reachability_map(graph):
    """Pack event descendants in integer bits to avoid quadratic Python sets."""
    bits = {i: 1 << n for n, i in enumerate(v for v in graph if isinstance(v, str))}
    reach = {}
    for node in reversed(list(nx.topological_sort(graph))):
        mask = 0
        for nxt in graph.successors(node):
            mask |= bits.get(nxt, 0) | reach[nxt]
        reach[node] = mask
    return reach, bits


def directions(db, method, groups, corrections):
    """Yield unordered pair once. -1 means a before b, +1 b before a, 0 abstain."""
    values = {} if method == "chronotrust" else sort_values(db, method, corrections)
    for ids in groups:
        if len({db.cases[i] for i in ids}) > 1:
            raise ValueError("Mixed case comparison")
        if method == "chronotrust":
            graph, blocked = partial_order(db, ids)
            reach, bits = _reachability_map(graph)
            # Topological iteration lets us traverse just once per left event.
            ids = [i for i in nx.topological_sort(graph) if i in db.events] + [
                i for i in ids if i not in graph
            ]
        for n, a in enumerate(ids):
            if method == "chronotrust":
                after = reach.get(a, 0)
            for b in ids[n + 1 :]:
                if method == "chronotrust":
                    direction = -1 if after & bits.get(b, 0) and b not in blocked[a] else 0
                elif a in values and b in values:
                    direction = (values[a] > values[b]) - (values[a] < values[b])
                else:
                    direction = 0
                yield a, b, direction


def sampled_directions(db, method, sampled_pairs_by_case, corrections):
    """Yield (a, b, direction) only for pre-sampled pairs (used when exact O(N^2) is infeasible)."""
    values = {} if method == "chronotrust" else sort_values(db, method, corrections)
    for case_ids, pairs in sampled_pairs_by_case:
        if method == "chronotrust":
            graph, blocked = partial_order(db, case_ids)
            reach, bits = _reachability_map(graph)
        for a, b in pairs:
            if method == "chronotrust":
                if reach.get(a, 0) & bits.get(b, 0) and b not in blocked[a]:
                    direction = -1
                elif reach.get(b, 0) & bits.get(a, 0) and a not in blocked[b]:
                    direction = 1
                else:
                    direction = 0
            elif a in values and b in values:
                direction = (values[a] > values[b]) - (values[a] < values[b])
            else:
                direction = 0
            yield a, b, direction
