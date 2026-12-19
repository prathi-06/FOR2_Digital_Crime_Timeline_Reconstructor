"""Differential checks runnable against either checkout. No production generator."""

import json
import random
import sqlite3
import sys
from collections import defaultdict
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace as NS

from eval.evaluate import _sample_eligible_pairs
from eval.scenarios import exercise
from trust.ordering import reconstruct_partial_order


def stamp(x):
    return (datetime(2032, 8, 2, tzinfo=UTC) + timedelta(seconds=x)).isoformat()


def closure(edges):
    graph = defaultdict(set)
    for a, b in edges:
        graph[a].add(b)
    pairs = set()
    for a in list(graph):
        todo = list(graph[a])
        while todo:
            b = todo.pop()
            if (a, b) in pairs:
                continue
            pairs.add((a, b))
            todo.extend(graph[b])
    return pairs


def engine(spans, order, trusted=False, quarantine=(), skip=(), roles=None):
    with closing(sqlite3.connect(":memory:")) as c:
        c.row_factory = sqlite3.Row
        c.executescript(Path("schema.sql").read_text())
        c.execute(
            "insert into sources values ('x','case','f','hash','UTC',1,?,'reference_clock')",
            (trusted,),
        )
        records = []
        for line, i in enumerate(order, 1):
            options = spans[i]
            basis = "explicit" if options else "unknown"
            state = (
                "conflicting"
                if i in quarantine
                else "single_source"
                if options
                else "unknown_clock_period"
            )
            rid, role = (roles or {}).get(i, (None, None))
            records.append(dict(event_id=str(i), fields=dict(role=role)))
            c.execute(
                "insert into events values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    str(i),
                    "x",
                    "f",
                    line,
                    "raw",
                    None,
                    i,
                    None,
                    None,
                    None,
                    None,
                    None,
                    basis,
                    None,
                    state,
                    "m",
                    json.dumps(dict(request_id=rid, session="shared")),
                ),
            )
            for k, (l, h) in enumerate(options):
                c.execute(
                    "insert into event_intervals values (?,?,'final',?,?,NULL)",
                    (str(i), str(k), stamp(l), stamp(h)),
                )
        prof = NS(source_id="x", sequence_trusted=trusted, role_field="role")
        reconstruct_partial_order(
            c, NS(sources=[prof]), records, {(str(a), str(b)) for a, b in skip}
        )
        edges = {
            (int(a), int(b))
            for a, b in c.execute(
                "select src_event,dst_event from edges where edge_type='order'"
            )
        }
        bounds = {
            int(i): (l, h)
            for i, l, h in c.execute(
                "select event_id,earliest_utc,latest_utc from events where time_basis='bounded'"
            )
        }
        return (
            edges,
            bounds,
            sorted(r[0] for r in c.execute("select flag_type from flags")),
        )


def randomized(rounds):
    checked = missing = 0
    for seed in range(rounds):
        rng = random.Random(734915 + seed)
        spans = {0: [(0, 1)], 1: [(1, 2)], 2: [(0, 2), (9, 11)], 3: []}
        for i in range(4, rng.randint(14, 37)):
            x = rng.randrange(32)
            spans[i] = [(x, x + rng.randint(1, 9))] if rng.random() > 0.15 else []
            if rng.random() < 0.32:
                spans[i].append((x + 12, x + 15))
        ids = list(spans)
        brute = {
            (a, b)
            for a in ids
            for b in ids
            if spans[a]
            and spans[b]
            and all(x[1] <= y[0] for x in spans[a] for y in spans[b])
        }
        for _ in range(2):
            rng.shuffle(ids)
            edges, _, flags = engine(spans, ids)
            assert not flags and closure(edges) == brute
            assert all(
                not any((a, k) in brute and (k, b) in brute for k in ids)
                for a, b in edges
            )
            checked += len(ids) * (len(ids) - 1)
        # Independent transitive predecessor and successor enumeration, including paths across runs of unknowns.
        series = {
            i: (
                [(4 * i, 4 * i + 1), (4 * i + 2, 4 * i + 3)]
                if rng.random() > 0.62
                else []
            )
            for i in ids
        }
        series[0] = [(0, 1)]
        series[len(ids) - 1] = [(4 * len(ids), 4 * len(ids) + 1)]
        rel = closure([(i, i + 1) for i in range(len(ids) - 1)])
        want = {}
        for i in ids:
            if not series[i]:
                l = max(
                    min(x[0] for x in series[a]) for a, b in rel if b == i and series[a]
                )
                h = min(
                    max(x[1] for x in series[b]) for a, b in rel if a == i and series[b]
                )
                want[i] = (stamp(l), stamp(h))
        assert engine(series, ids, True)[1] == want
        missing += len(want)
    return dict(seeds=rounds, directed_checks=checked, unknown_bounds=missing)


def challenges():
    x = {0: [(0, 1)], 1: [], 2: [], 3: [(10, 11)]}
    wrong = engine(x, list(x), True, quarantine={1})[1]
    s = {0: [(0, 1)], 1: [(1, 2)], 2: [(2, 6)], 3: [(3, 4)]}
    skipped = engine(s, list(s), skip={(1, 3)})[0]
    imp = engine(s, list(s), roles={0: ("a", "response"), 3: ("a", "request")})
    cycle = engine(
        {0: [], 1: [], 2: []},
        [2, 1, 0],
        True,
        roles={0: ("a", "response"), 2: ("a", "request")},
    )
    assert (
        imp[2] == ["impossible_order"] and cycle[2] == ["order_cycle"] and not cycle[0]
    )
    return dict(
        bound_through_conflict=wrong,
        skipped_witness_loses_edge=(0, 3) not in closure(skipped),
        impossible=imp[2],
        cycle=cycle[2],
    )


def shifts():
    result = []
    for pattern in [
        [(32, 0), (32, 24)],
        [(62, 0), (2, 24)],
        [(2, 24), (62, 0)],
        [(31, 0), (2, 24), (31, 0)],
        [(3, 0), (61, -23), (5, 130)],
        [(62, 0), (2, 95)],
        [(25, 0), (2, 120), (38, -93)],
    ]:
        arr = [x for n, x in pattern for _ in range(n)]
        obs = exercise("jump", arr)
        result.append(
            dict(
                periods=pattern,
                offsets=obs["segment_offsets_s"],
                contained=obs["contained"],
                total=len(arr),
                correct=obs["segment_offsets_s"] == [x for n, x in pattern],
            )
        )
    return result


def sampling():
    cases = {c: [c + str(i) for i in range(100)] for c in ["A", "B"]}
    truth = {
        i: (j, j) if c == "A" or j >= 90 else (0, 0)
        for c, ids in cases.items()
        for j, i in enumerate(ids)
    }
    counts = []
    for seed in range(200):
        samples, pop, n = _sample_eligible_pairs(cases, truth, 600, seed)
        for ids, pairs in samples:
            assert len(set(pairs)) == len(pairs) and all(
                a != b and a[0] == b[0] and truth[a] != truth[b] for a, b in pairs
            )
        counts.append(len(samples[1][1]))
    return dict(
        actual_population=5895,
        reported_population=pop,
        target_B=600 * 945 / 5895,
        average_B=sum(counts) / len(counts),
        min_B=min(counts),
        max_B=max(counts),
    )


if __name__ == "__main__":
    results = dict(
        sweep=randomized(250),
        adversarial=challenges(),
        shifts=shifts(),
        sampling=sampling(),
    )
    Path(sys.argv[1]).write_text(json.dumps(results, indent=2))
    print(results)
