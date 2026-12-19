"""Offline HTML, escaped throughout. Reports use complete case context for flags."""

from html import escape

from eval.provenance import memberships, reference_row, summary
from eval.records import flag_ids

from .timesketch import manifest


def h(value):
    return escape(str(value) if value is not None else "—")


def table(rows, keys):
    if not rows:
        return "<p>No records available.</p>"
    return (
        "<div><table><tr>"
        + "".join(f"<th>{h(k)}</th>" for k in keys)
        + "</tr>"
        + "".join(
            "<tr>" + "".join(f"<td>{h(row.get(k))}</td>" for k in keys) + "</tr>"
            for row in rows
        )
        + "</table></div>"
    )


def report(db, case, sources, fixture=False, results=None):
    sources = [s for s in sources if db.sources[s]["case_id"] == case]
    ids = {i for i, e in db.events.items() if e["source_id"] in sources}
    flags = [f for f in db.flags if ids.intersection(flag_ids(f))]
    refs = ids.union(*(flag_ids(f) for f in flags))
    segments = [s for s in db.segments if s["source_id"] in sources]
    anchors = [
        a for a in db.anchors if a["event_id"] in ids and a.get("validated") == 1
    ]
    edges = [
        e
        for e in db.edges
        if e["edge_type"] == "order" and {e["src_event"], e["dst_event"]} <= refs
    ]
    provenance = summary(db, sources)
    parts = [
        """<!doctype html><html lang="en"><meta charset="utf-8"><title>ChronoTrust investigation</title>
    <style>body{font:15px/1.5 system-ui;color:#162537;margin:4%}h2{margin-top:32px;color:#00675e}
    div{overflow:auto}td,th{vertical-align:top;padding:8px;text-align:left;border-bottom:1px solid #cbd6dc}
    th{background:#edf3f6}pre{white-space:pre-wrap;overflow-wrap:anywhere}article{border-top:1px solid #95a6ba}
    </style><body><strong>CHRONOTRUST · EVIDENCE REVIEW</strong>""",
        f"<h1>{h(case)}</h1><p>{'Fixture demo' if fixture else 'Pipeline database'} · {len(sources)} sources · {len(ids)} events · {len(anchors)} validated anchors · {len(segments)} segments · {len(flags)} flags</p>",
        f"<p>{sum(not db.spans(i) for i in ids)} without final bounds. {sum(db.events[i].get('clock_status') == 'conflicting' for i in ids)} conflicting events. Scope includes all events from selected sources. Linked records from other sources are included for flag context.</p>",
        table(
            [db.sources[s] for s in sources],
            ["source_id", "file_name", "sha256", "clock_state", "tz"],
        ),
        "<h2>Time estimates and exclusions</h2><p>The Timesketch file contains representative estimates only. This register includes events omitted from it. Disputed intervals remain visible for review.</p>",
        table(
            list(manifest(db, sorted(ids))),
            ["event_id", "disposition", "final_candidates"],
        ),
        "<h2>Anchor decisions</h2>",
        table([provenance], list(provenance)),
        table(
            memberships(db, sources),
            ["anchor_id", "event_id", "fit", "field_used", "skew_s"],
        ),
        "<h2>Clock segments</h2>",
        table(
            segments,
            [
                "source_id",
                "segment_id",
                "start_seq",
                "end_seq",
                "offset_s",
                "method",
                "boundary_uncertain",
                "evidence_text",
            ],
        ),
        "<h2>Supported findings</h2><p>Validated time anchors</p>",
        table(
            anchors, ["anchor_id", "event_id", "trusted_utc", "skew_s", "field_used"]
        ),
        "<h2>Contradictions and clock changes</h2><p>These records warrant review. They do not establish deliberate manipulation.</p>",
        table(flags, ["flag_id", "flag_type", "explanation", "event_ids_json"]),
        "<h2>Recorded order constraints</h2><p>Constraints can disagree with timestamps or each other. Review flagged relationships before interpreting order.</p>",
        table(edges, ["src_event", "dst_event", "reason"]),
    ]
    if results:
        parts += [
            (f"<p>Sampled ordering estimates from {results['sample_size']} of {results['population_eligible_pairs']} eligible pairs, seed {results['sample_seed']}.</p>" if results.get("evaluation_mode") == "sampled" else "<p>Exhaustive pair evaluation.</p>"),
            "<h2>Validation · entire database</h2><p>Rates are fractions. Dashes indicate unavailable metrics. Throughput measures evaluation only.</p>",
            table(
                results["methods"] + [reference_row(results)],
                list(results["methods"][0]),
            ),
            "<p>Global skew requires validated anchors. The reference-preserving variant uses zero correction for declared reference clocks.</p>",
            "<h3>Version comparison on matching evidence</h3>"
            + table(results["comparison"], list(results["comparison"][0]))
            if results.get("comparison")
            else "",
            "<h3>Non-conflicting records</h3>",
            table(
                [results["interval_audit"]["non_conflicting"]],
                ["total", "events_with_intervals", "contained", "without_intervals"],
            ),
            "<h3>Candidate widths in seconds</h3>",
            table(
                [results["interval_audit"]["candidate_width_s"]],
                ["n", "min", "median", "mean", "max"],
            ),
            "<h3>Pair counts by case</h3>",
            table(
                results["by_case"],
                [
                    "case_id",
                    "method",
                    "eligible_pairs",
                    "correct_pairs",
                    "incorrect_pairs",
                    "abstained_pairs",
                ],
            ),
            "<h3>Exact boundary matches · shared segments</h3>",
            table([results["shared_skew"]], list(results["shared_skew"])),
            table(
                results["segment_errors"],
                [
                    "source_id",
                    "start_seq",
                    "end_seq",
                    "true_offset_s",
                    "global_skew_error_s",
                    "chronotrust_error_s",
                ],
            ),
            "<h3>Interval containment</h3>",
            f"<p>{results['interval_audit']['contained']} of {results['interval_audit']['events_with_intervals']} events with final intervals contain the labeled instant. Records outside all candidates are {h(', '.join(results['interval_audit']['outside']) or 'none')}. Missing bounds affect {len(results['interval_audit']['without_intervals'])} events.</p>",
            "<h3>Pipeline measurements</h3>",
            table(
                results["pipeline_runs"],
                ["run_id", "event_count", "elapsed_s", "events_per_second"],
            ),
        ]
    parts += [
        "<h2>Assumptions and limitations</h2><p>Read-only SQLite snapshot. Research prototype. Hashes are recorded values. JSON array entries may be reserialized and use one-based record indices. Policy-validated anchor counts can include outliers excluded from fitting. No independent verification of provenance. Intervals are half-open UTC alternatives. A representative estimate cannot establish order. Unbounded events can still have sequence constraints. Association alone establishes neither order nor cause. Exact flag matching and conservative abstention affect scores.</p>",
        "<h2>Evidence references</h2>",
    ]
    for i in sorted(refs):
        e = db.events[i]
        spans = " OR ".join(
            f"[{lo.isoformat()}, {hi.isoformat()})" for lo, hi, _, _ in db.spans(i)
        )
        parts.append(f"""<article><h3>{h(i)} · {h(e.get("message"))}</h3>
        <p>{h(e.get("file_name"))} · line {h(e.get("line_no"))} · {h(e.get("source_id"))}</p>
        <pre>SHA-256 {h(db.sources[e["source_id"]].get("sha256"))}</pre>
        <p>{h(e.get("clock_status"))} · {h(e.get("time_basis"))} · normalized {h(e.get("normalized_utc"))}<br>
        Final UTC {h(spans or "Unresolved")}</p><pre>{h(e.get("raw_text"))}</pre></article>""")
    return "".join(parts) + "</body></html>"
